// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! AX210+ TX queue with single-frame and cumulative Block Ack completion.
//! The allocation command exposes DMA
//! addresses, so the queue must be retained even if that command times out.

#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{vec, vec::Vec};
use narf_io::DmaBuffer;

use super::{
    boot_context::{put16, put32, put64},
    runtime::{dma_barrier, write_dma},
    transport::IwlMmio,
    tx_gen2,
};

pub const DEPTH: usize = 128;

/// Driver-private `assist` marker (never a firmware `offload_assist` bit):
/// the host already protected this frame (software WEP, mld
/// `iwl_mld_set_key_add` -EOPNOTSUPP), so it goes out with
/// `IWL_TX_FLAGS_ENCRYPT_DIS` as mvm/mld TX does for `control.hw_key == NULL`.
pub(in crate::iwlwifi) const HOST_PROTECTED: u32 = 1 << 31;

#[derive(Debug)]
pub struct DataQueue {
    dma_device: narf_io::DmaDevice,
    pre_ax210: bool,
    descriptors: DmaBuffer,
    byte_counts: DmaBuffer,
    pending: Vec<Option<DmaBuffer>>,
    id: Option<u16>,
    station_tid: Option<(u8, u8)>,
    /// Further MLD link STAs served by this queue (Linux SCD_QUEUE_CONFIG
    /// MODIFY new_sta_mask); the allocating station bit is never removed.
    link_stations: u32,
    aggregated: bool,
    removing: bool,
    read: u16,
    write: u16,
    #[cfg(any(test, feature = "kernel-test"))]
    trace: Option<super::runtime::model::TxTrace>,
}

impl DataQueue {
    pub fn new() -> Result<Self, &'static str> {
        Self::for_format(super::rx_rfh::CompletionFormat::Ax210)
    }
    pub(super) fn for_format(
        format: super::rx_rfh::CompletionFormat,
    ) -> Result<Self, &'static str> {
        Self::for_format_for(narf_io::DmaDevice::coherent(), format)
    }
    pub(super) fn for_format_for(
        dma_device: narf_io::DmaDevice,
        format: super::rx_rfh::CompletionFormat,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            pre_ax210: format == super::rx_rfh::CompletionFormat::Qu,
            descriptors: super::runtime::dma_alloc_for(&dma_device, DEPTH * 256)?,
            byte_counts: super::runtime::dma_alloc_for(&dma_device, 2048)?,
            dma_device,
            pending: (0..DEPTH).map(|_| None).collect(),
            id: None,
            station_tid: None,
            link_stations: 0,
            aggregated: false,
            removing: false,
            read: 0,
            write: 0,
            #[cfg(any(test, feature = "kernel-test"))]
            trace: None,
        })
    }

    pub fn configure(&mut self, station: u8, tid: u8) -> Result<[u8; 36], &'static str> {
        if station >= 32 || tid > 16 {
            return Err("invalid TX station/TID");
        }
        let mut bytes = [0; 36];
        put32(&mut bytes, 4, 1 << station);
        bytes[8] = tid;
        put32(&mut bytes, 16, DEPTH.ilog2() - 3);
        put64(&mut bytes, 20, self.byte_counts.dma_addr().raw());
        put64(&mut bytes, 28, self.descriptors.dma_addr().raw());
        self.station_tid = Some((station, tid));
        Ok(bytes)
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn trace_for_model(&mut self, trace: Option<super::runtime::model::TxTrace>) {
        self.trace = trace;
    }

    pub fn enable_aggregation(&mut self) {
        self.aggregated = self.station_tid.is_some_and(|(_, tid)| tid < 8);
    }
    pub(super) fn gen2_aggregation(&mut self, enabled: bool) -> Result<(), &'static str> {
        if !self.pre_ax210 || !self.belongs_to(0, 0) || !self.is_idle() {
            return Err("Gen2 aggregation transition requires idle station0/TID0");
        }
        self.aggregated = enabled;
        Ok(())
    }

    pub(super) fn aggregated(&self) -> bool {
        self.aggregated
    }
    /// The firmware STA mask this allocated queue currently serves.
    pub(super) fn station_mask(&self) -> Option<u32> {
        let (station, _) = self.station_tid?;
        self.id?;
        Some(1 << station | self.link_stations)
    }
    pub(super) fn tid(&self) -> Option<u8> {
        self.station_tid.map(|(_, tid)| tid)
    }
    /// Adopt a firmware-acknowledged MODIFY. Only an idle, retained queue
    /// may change link STAs, and its allocating station stays a member.
    pub(super) fn modify_station_mask(&mut self, old: u32, new: u32) -> Result<(), &'static str> {
        let (station, _) = self.station_tid.ok_or("unallocated TX queue mask change")?;
        if self.removing
            || !self.is_idle()
            || self.station_mask() != Some(old)
            || new & (1 << station) == 0
        {
            return Err("TX queue STA mask change ownership/outstanding mismatch");
        }
        self.link_stations = new & !(1 << station);
        Ok(())
    }
    pub(super) fn begin_remove(&mut self, station: u8, tid: u8) -> Result<(), &'static str> {
        if self.removing || !self.belongs_to(station, tid) || !self.is_idle() {
            return Err("TX queue remove ownership/outstanding phase mismatch");
        }
        self.removing = true;
        Ok(())
    }
    pub(super) fn ready_binding(&self, station: u8, tid: u8) -> bool {
        !self.removing && self.belongs_to(station, tid) && self.is_idle()
    }

    pub fn validate_ba(&self, station: u8, tid: u8, ssn: u16) -> Result<(), &'static str> {
        if !self.aggregated || self.station_tid != Some((station, tid)) {
            return Err("BA completion for unnegotiated station/TID");
        }
        self.validate_reclaim(self.native_pointer(ssn))
    }

    fn native_pointer(&self, pointer: u16) -> u16 {
        // cfg/22000.c max_tfd_queue_size256; pcie/tx.c reclaims using
        // the physical ring index. Keep a monotonic host token separately
        // from the source's8-bit Qu scheduler pointer (and12-bit WLAN SN).
        if self.pre_ax210 {
            self.read
                .wrapping_add(pointer.wrapping_sub(self.read) & 255)
        } else {
            pointer
        }
    }

    fn validate_reclaim(&self, ssn: u16) -> Result<(), &'static str> {
        let count = ssn.wrapping_sub(self.read) as usize;
        if count > self.write.wrapping_sub(self.read) as usize || count >= DEPTH {
            return Err("TX reclaim outside outstanding interval");
        }
        for offset in 0..count {
            if self.pending[(self.read as usize + offset) & (DEPTH - 1)].is_none() {
                return Err("TX reclaim for unowned descriptor");
            }
        }
        Ok(())
    }

    /// Validate the whole interval before releasing any device-owned buffer.
    pub fn reclaim(&mut self, ssn: u16) -> Result<(), &'static str> {
        let ssn = self.native_pointer(ssn);
        self.validate_reclaim(ssn)?;
        while self.read != ssn {
            self.pending[self.read as usize & (DEPTH - 1)] = None;
            self.read = self.read.wrapping_add(1);
        }
        Ok(())
    }

    pub fn has_completed(&self, ssn: u16) -> bool {
        self.read.wrapping_sub(ssn) < 0x8000
    }

    pub fn next_completion(&self) -> u16 {
        self.read.wrapping_add(1)
    }

    pub fn activate(&mut self, response: &[u8]) -> Result<u16, &'static str> {
        if self.id.is_some() || response.len() != 8 {
            return Err("invalid TX allocation response");
        }
        let id = u16::from_le_bytes(response[..2].try_into().unwrap());
        if id == 0 || id >= 512 || response[2..4] != [0; 2] || response[6..8] != [0; 2] {
            return Err("TX queue allocation rejected");
        }
        let pointer = u16::from_le_bytes(response[4..6].try_into().unwrap());
        self.id = Some(id);
        let initial = if self.pre_ax210 {
            pointer & 255
        } else {
            pointer
        };
        self.read = initial;
        self.write = initial;
        Ok(id)
    }

    pub(super) fn ap_snapshot(&self, station: u8) -> Option<(u16, u8, u16, u16)> {
        let (owned, tid) = self.station_tid?;
        (owned == station).then_some((self.id?, tid, self.read, self.write))
    }
    pub(super) fn validate_ap_flush(
        &self,
        read: u16,
        write: u16,
        before: u16,
        after: u16,
    ) -> Result<(), &'static str> {
        let normalize = |v: u16| {
            if self.pre_ax210 {
                read.wrapping_add(v.wrapping_sub(read) & 255)
            } else {
                v
            }
        };
        let before = normalize(before);
        let after = normalize(after);
        if before.wrapping_sub(read) > write.wrapping_sub(read) || after != write {
            return Err("AP flush read pointers exceed exact outstanding native prefix");
        }
        self.validate_reclaim(self.native_pointer(after))
    }
    /// `iwl_txq_set_q_ptrs`: after WoWLAN the firmware scheduler advanced
    /// this queue by the frames it transmitted from D3; the drained host
    /// ring follows it so later TFDs and BA reclaims use the firmware's
    /// index. The host token keeps its own allocation-time origin, so the
    /// move is relative (Linux's absolute `seq >> 4` assumes origin zero).
    pub(super) fn advance_pointers(&mut self, frames: u16) -> Result<(), &'static str> {
        if self.removing || !self.is_idle() {
            return Err("TX queue pointers moved with outstanding descriptors");
        }
        self.write = self.write.wrapping_add(frames);
        self.read = self.write;
        Ok(())
    }

    pub fn is_idle(&self) -> bool {
        self.read == self.write
    }

    pub(super) fn belongs_to(&self, station: u8, tid: u8) -> bool {
        self.station_tid == Some((station, tid))
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn model_dma_addresses(&self) -> (u64, u64) {
        (
            self.byte_counts.dma_addr().raw(),
            self.descriptors.dma_addr().raw(),
        )
    }

    pub fn has_space(&self) -> bool {
        !self.removing && (self.write.wrapping_sub(self.read) as usize) < DEPTH - 1
    }

    pub fn id(&self) -> Option<u16> {
        self.id
    }

    pub fn send(
        &mut self,
        mmio: &mut impl IwlMmio,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
    ) -> Result<u16, &'static str> {
        self.send_assisted(mmio, frame, header_len, rate, 0)
    }

    /// `assist` carries the checksum `offload_assist` bits prepared by
    /// [`super::csum::prepare_tx`]; the MAC-header size and pad bits are
    /// always derived here from the actual header geometry. With
    /// [`HOST_PROTECTED`] the frame is already protected by the host.
    pub fn send_assisted(
        &mut self,
        mmio: &mut impl IwlMmio,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
        assist: u32,
    ) -> Result<u16, &'static str> {
        if assist & HOST_PROTECTED != 0 {
            if frame.get(1).is_none_or(|fc| fc & 0x40 == 0) {
                return Err("host-protected frame without Protected");
            }
            return self.send_inner(
                mmio,
                frame,
                header_len,
                rate,
                assist & !HOST_PROTECTED,
                Some(false),
                false,
            );
        }
        self.send_inner(mmio, frame, header_len, rate, assist, None, false)
    }
    /// AP key authority chooses encryption independently of Protected FC:
    /// native BIP group management can have that bit clear. Existing station
    /// callers retain their original Protected-FC selection unchanged.
    pub(super) fn send_ap(
        &mut self,
        mmio: &mut impl IwlMmio,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
        encrypt: bool,
    ) -> Result<u16, &'static str> {
        if !encrypt && frame.get(1).is_some_and(|fc| fc & 0x40 != 0) {
            return Err("AP protected frame has no installed native encryption owner");
        }
        self.send_ap_assisted(mmio, frame, header_len, rate, encrypt, 0)
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_ap_assisted(
        &mut self,
        mmio: &mut impl IwlMmio,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
        encrypt: bool,
        assist: u32,
    ) -> Result<u16, &'static str> {
        if !encrypt && frame.get(1).is_some_and(|fc| fc & 0x40 != 0) {
            return Err("AP protected frame lacks native key owner");
        }
        self.send_inner(mmio, frame, header_len, rate, assist, Some(encrypt), false)
    }
    /// Linux mvm/tx.c and mld/tx.c set ENCRYPT_DIS when mac80211 supplies
    /// actual host crypto (`control.hw_key == NULL`). Retain that distinction:
    /// this entry borrows the real GO host key/PN owner, while send_ap_assisted
    /// continues to refuse a raw Protected frame with firmware crypto disabled.
    #[cfg(feature = "builtin")]
    pub(super) fn send_go_group(
        &mut self,
        mmio: &mut impl IwlMmio,
        session: &mut super::ap_session::Session,
        frame: &mut Vec<u8>,
        header: usize,
        rate: Option<u32>,
    ) -> Result<u16, &'static str> {
        if !self.belongs_to(super::ap_wire::MCAST, 0)
            || self.id.is_none_or(|id| !session.owns_go_group_queue(id))
        {
            return Err("GO host group requires its exact multicast queue");
        }
        session.protect_go_group(frame, header)?;
        self.send_inner(mmio, frame, header, rate, 0, Some(false), false)
    }
    #[allow(clippy::too_many_arguments)]
    /// A monitor-injected MPDU on the monitor station queue
    /// (`iwl_mvm_tx_skb_non_sta`, `iwl_mld_tx_skb`): ENCRYPT_DIS (mac80211
    /// `IEEE80211_TX_INTFL_DONT_ENCRYPT`, so a Protected body is sent as
    /// injected), the host rate, and the frame's own MAC header, including
    /// the 10/16-octet control headers `ieee80211_hdrlen` allows.
    pub(super) fn send_injected(
        &mut self,
        mmio: &mut impl IwlMmio,
        frame: &[u8],
        header_len: usize,
        rate: u32,
    ) -> Result<u16, &'static str> {
        self.send_inner(mmio, frame, header_len, Some(rate), 0, Some(false), true)
    }
    #[allow(clippy::too_many_arguments)]
    fn send_inner(
        &mut self,
        mmio: &mut impl IwlMmio,
        frame: &[u8],
        header_len: usize,
        rate: Option<u32>,
        assist: u32,
        encrypt: Option<bool>,
        injected: bool,
    ) -> Result<u16, &'static str> {
        use super::csum::{OFFLD_IP_HDR, OFFLD_L4_EN};
        let amsdu = assist & (1 << 14) != 0;
        if assist & !(1 << OFFLD_L4_EN | 0x3f << OFFLD_IP_HDR | 1 << 14) != 0
            || amsdu
                && (assist != 1 << 14
                    || header_len != 26
                    || frame.first() != Some(&0x88)
                    || frame.get(24).is_none_or(|qos| qos & 0x80 == 0))
            || !amsdu
                && frame.first() == Some(&0x88)
                && frame.get(24).is_some_and(|qos| qos & 0x80 != 0)
        {
            return Err("unsupported TX offload_assist request");
        }
        if !mmio.authorized() {
            return Err("Wi-Fi authority revoked");
        }
        let id = self.id.ok_or("TX queue not activated")?;
        if frame.len() < header_len
            || frame.len() > 4095
            || !((24..=36).contains(&header_len) || injected && matches!(header_len, 10 | 16))
            || header_len % 2 != 0
        {
            return Err("invalid TX frame geometry");
        }
        if !self.has_space() {
            return Err("TX queue full");
        }
        let slot = self.write as usize & (DEPTH - 1);
        if self.pending[slot].is_some() {
            return Err("TX slot still owned by device");
        }
        // Linux mvm/tx.c and mld/tx.c make AMSDU/PAD exclusive.
        // pcie/gen1_2/tx-gen2.c passes !amsdu to build_tx: TB1 ends
        // immediately after an A-MSDU's QoS header, without a dword gap.
        let padding = if amsdu {
            0
        } else {
            header_len.next_multiple_of(4) - header_len
        };
        // Short command header, generation-selected TX command, then the
        // MAC header and payload. Ordinary headers use a dword pad; an
        // A-MSDU has no gap. The native length excludes any padding.
        let command_bytes = if self.pre_ax210 { 20 } else { 28 };
        let mac_offset = 4 + command_bytes;
        let mut bytes = vec![0; mac_offset + frame.len() + padding];
        bytes[0] = 0x1c;
        put16(&mut bytes, 2, ((id & 0x1f) << 8) | slot as u16);
        put16(&mut bytes, 4, frame.len() as u16);
        // Protected frames use the station's firmware CCMP key. The
        // firmware inserts IV/MIC and advances its TX packet number.
        let encrypt = encrypt.unwrap_or(frame[1] & 0x40 != 0);
        let flags = u16::from(rate.is_some()) | if encrypt { 0 } else { 2 };
        let offload = assist
            | ((header_len / 2) as u32) << super::csum::OFFLD_MH_SIZE
            | if padding != 0 {
                1 << super::csum::OFFLD_PAD
            } else {
                0
            };
        if self.pre_ax210 {
            put16(&mut bytes, 6, offload as u16);
            put32(&mut bytes, 8, u32::from(flags));
        } else {
            put16(&mut bytes, 6, flags);
            put32(&mut bytes, 8, offload);
        }
        put32(&mut bytes, 20, rate.unwrap_or(0));
        bytes[mac_offset..mac_offset + header_len].copy_from_slice(&frame[..header_len]);
        bytes[mac_offset + header_len + padding..].copy_from_slice(&frame[header_len..]);
        let dma = super::runtime::dma_alloc_for(&self.dma_device, bytes.len())?;
        write_dma(&dma, 0, &bytes);
        let mut descriptor = tx_gen2::TfhTfd::default();
        descriptor
            .push_tb(dma.dma_addr().raw(), 20)
            .map_err(|_| "invalid data TB0")?;
        let payload_offset = mac_offset + header_len + padding;
        descriptor
            .push_tb(dma.dma_addr().raw() + 20, (payload_offset - 20) as u16)
            .map_err(|_| "invalid data TB1")?;
        if frame.len() != header_len {
            descriptor
                .push_tb(
                    dma.dma_addr().raw() + payload_offset as u64,
                    (frame.len() - header_len) as u16,
                )
                .map_err(|_| "invalid data TB2")?;
        }
        let count = if self.pre_ax210 {
            tx_gen2::bc_entry_pre_ax210(frame.len() as u16, descriptor.filled_bytes())
        } else {
            tx_gen2::bc_entry_ax210(frame.len() as u16, descriptor.filled_bytes())
        }
        .map_err(|_| "invalid TX byte count")?;
        // SAFETY: fully initialized packed wire structure has no holes.
        let wire = unsafe {
            core::slice::from_raw_parts((&descriptor as *const tx_gen2::TfhTfd).cast::<u8>(), 256)
        };
        write_dma(&self.descriptors, slot * 256, wire);
        write_dma(&self.byte_counts, slot * 2, &count.tfd_offset.to_le_bytes());
        self.pending[slot] = Some(dma);
        self.write = self.write.wrapping_add(1);
        dma_barrier();
        let wire_pointer = if self.pre_ax210 {
            self.write & 255
        } else {
            self.write
        };
        mmio.write(
            tx_gen2::HBUS_TARG_WRPTR,
            tx_gen2::tx_doorbell(id as u32, u32::from(wire_pointer)),
        );
        #[cfg(any(test, feature = "kernel-test"))]
        if let Some(trace) = &self.trace {
            trace.published(
                id,
                wire_pointer,
                self.pending[slot]
                    .as_ref()
                    .ok_or("private packet DMA absent")?,
                &self.descriptors,
                slot,
                mmio.read(tx_gen2::HBUS_TARG_WRPTR),
            )?;
        }
        Ok(self.write)
    }

    /// Validate the entire reclaim interval before dropping any DMA.
    /// A legacy queue advances one slot. An aggregated queue's single-frame
    /// retry can retire an interval containing earlier acknowledged frames.
    pub fn complete(&mut self, response: &[u8]) -> Result<(u16, bool), &'static str> {
        if response.len() != 48 || response[0] != 1 {
            return Err("invalid unaggregated TX response");
        }
        let id = u16::from_le_bytes(response[36..38].try_into().unwrap());
        let raw_ssn = u32::from_le_bytes(response[44..48].try_into().unwrap());
        // mvm/tx.c::iwl_mvm_get_scd_ssn: Qu uses12 bits, AX21016.
        // Reconstruct the retained monotonic descriptor interval across wrap.
        let mask = if self.pre_ax210 { 0xfff } else { 0xffff };
        if raw_ssn & !mask != 0 {
            return Err("TX completion SSN reserved bits");
        }
        let ssn = if self.pre_ax210 {
            self.native_pointer(raw_ssn as u16)
        } else {
            raw_ssn as u16
        };
        if self.id != Some(id)
            || self.read == self.write
            || ssn == self.read
            || (!self.aggregated && ssn != self.read.wrapping_add(1))
        {
            return Err("TX completion outside outstanding interval");
        }
        self.reclaim(ssn)?;
        Ok((ssn, matches!(response[40], 1 | 2)))
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    struct Mmio;
    impl IwlMmio for Mmio {
        fn read(&mut self, _: u32) -> u32 {
            0
        }
        fn write(&mut self, _: u32, _: u32) {}
    }
    fn smoke_gen2_native_tx_command_and_dword_byte_count() -> TestResult {
        let mut q = DataQueue::for_format(super::super::rx_rfh::CompletionFormat::Qu).unwrap();
        q.activate(&[17, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut frame = [0; 26];
        frame[0] = 8;
        frame[1] = 1;
        frame[24..].copy_from_slice(&[9, 10]);
        if let Err(error) = q.send(&mut Mmio, &frame, 24, Some(0x4100)) {
            if error == "iwlwifi DMA allocation failed" {
                return TestResult::Skip("iwlwifi fixture DMA allocation failed");
            }
            return TestResult::Fail(error);
        }
        let bytes = q.pending[0].as_ref().unwrap().as_slice();
        if bytes[4..24]
            != [
                26, 0, 0, 12, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 65, 0, 0,
            ]
            || bytes[24..50] != frame
            || q.byte_counts.as_slice()[..2] != [7, 0]
        {
            return TestResult::Fail(
                "Gen2 owner used AX210 command extent/fields or byte-count units",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/gen2",
        smoke_gen2_native_tx_command_and_dword_byte_count
    );

    fn smoke_native_amsdu_omits_pad_flag_and_gap_in_both_tfh_command_layouts() -> TestResult {
        use super::super::rx_rfh::CompletionFormat;
        for (format, mac, remainder) in [
            (CompletionFormat::Qu, 24, 30),
            (CompletionFormat::Ax210, 32, 38),
        ] {
            let mut q = DataQueue::for_format(format).unwrap();
            q.activate(&[17, 0, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut frame = [0; 48];
            frame[0] = 0x88;
            frame[1] = 0x41;
            frame[24] = 0x80;
            // One literal Ethernet subframe: DA/SA, BE length8, LLC/SNAP.
            let body = [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0, 8, 0xaa,
                0xaa, 3, 0, 0, 0, 8, 0,
            ];
            frame[26..].copy_from_slice(&body);
            q.send_assisted(&mut Mmio, &frame, 26, None, 1 << 14)
                .unwrap();
            let dma = q.pending[0].as_ref().unwrap();
            let bytes = dma.as_slice();
            let tfd = q.descriptors.as_slice();
            let offload = if format == CompletionFormat::Qu {
                u32::from(u16::from_le_bytes(bytes[6..8].try_into().unwrap()))
            } else {
                u32::from_le_bytes(bytes[8..12].try_into().unwrap())
            };
            let address = |at| u64::from_le_bytes(tfd[at..at + 8].try_into().unwrap());
            if offload != 0x4d00
                // The allocator retains whole pages; only the three
                // independently checked TFD extents are device-visible.
                || usize::from(u16::from_le_bytes(tfd[2..4].try_into().unwrap()))
                    + usize::from(u16::from_le_bytes(tfd[12..14].try_into().unwrap()))
                    + usize::from(u16::from_le_bytes(tfd[22..24].try_into().unwrap()))
                    != mac + 48
                || bytes[mac + 24..mac + 26] != [0x80, 0]
                || bytes[mac + 26..mac + 48] != body
                || tfd[..4] != [3, 0, 20, 0]
                || tfd[12..14] != [remainder, 0]
                || tfd[22..24] != [22, 0]
                || address(4) != dma.dma_addr().raw()
                || address(14) != address(4) + 20
                || address(24) != address(4) + (mac + 26) as u64
            {
                return TestResult::Fail(
                    "native A-MSDU/PAD exclusivity or independent TFH TB extent/address",
                );
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/runtime",
        smoke_native_amsdu_omits_pad_flag_and_gap_in_both_tfh_command_layouts
    );

    fn smoke_tx_adaptive_rate_and_qos_padding() -> TestResult {
        let Ok(mut q) = DataQueue::new() else {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        };
        q.activate(&[17, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut frame = [0; 40];
        frame[0] = 0x88;
        frame[1] = 0x41;
        frame[24] = 6;
        frame[26..].fill(0x55);
        if let Err(error) = q.send(&mut Mmio, &frame, 26, None) {
            if error == "iwlwifi DMA allocation failed" {
                return TestResult::Skip("iwlwifi fixture DMA allocation failed");
            }
            return TestResult::Fail(error);
        }
        let dma = q.pending[0].as_ref().unwrap().as_slice();
        if dma[6..8] != [0, 0]
            || dma[20..24] != [0; 4]
            || dma[8..12] != (13u32 << 8 | 1 << 13).to_le_bytes()
            || dma[56..60] != [6, 0, 0, 0]
            || dma[60..74] != [0x55; 14]
        {
            return TestResult::Fail("adaptive encrypted QoS command flags/TB padding");
        }
        frame[1] = 1;
        if let Err(error) = q.send(&mut Mmio, &frame, 26, Some(0x4100)) {
            if error == "iwlwifi DMA allocation failed" {
                return TestResult::Skip("iwlwifi fixture DMA allocation failed");
            }
            return TestResult::Fail(error);
        }
        let dma = q.pending[1].as_ref().unwrap().as_slice();
        if dma[6..8] != [3, 0] || dma[20..24] != 0x4100u32.to_le_bytes() {
            return TestResult::Fail("fixed-rate plaintext management flags");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/runtime",
        smoke_tx_adaptive_rate_and_qos_padding
    );

    fn smoke_tx_credit_requires_valid_completion_across_wrap() -> TestResult {
        let Ok(mut q) = DataQueue::new() else {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        };
        q.activate(&[17, 0, 0, 0, 0xfe, 0xff, 0, 0]).unwrap();
        for _ in 0..DEPTH - 1 {
            if let Err(error) = q.send(&mut Mmio, &[0; 24], 24, None) {
                if error == "iwlwifi DMA allocation failed" {
                    return TestResult::Skip("iwlwifi fixture DMA allocation failed");
                }
                return TestResult::Fail(error);
            }
        }
        let write = q.write;
        if q.has_space()
            || q.send(&mut Mmio, &[0; 24], 24, None).is_ok()
            || q.write != write
            || q.pending.iter().flatten().count() != DEPTH - 1
        {
            return TestResult::Fail("full TX ring lost ownership or accepted more DMA");
        }
        let mut response = [0; 48];
        response[0] = 1;
        put16(&mut response, 36, 17);
        response[40] = 1;
        // A forged completion skipping the oldest slot cannot create credit.
        if q.complete(&response).is_ok() || q.has_space() {
            return TestResult::Fail("invalid completion created TX credit");
        }
        put32(&mut response, 44, 0xffff);
        if q.complete(&response) != Ok((0xffff, true)) || !q.has_space() {
            return TestResult::Fail("valid completion did not wake TX credit");
        }
        if let Err(error) = q.send(&mut Mmio, &[0; 24], 24, None) {
            if error == "iwlwifi DMA allocation failed" {
                return TestResult::Skip("iwlwifi fixture DMA allocation failed");
            }
            return TestResult::Fail(error);
        }
        put32(&mut response, 44, 0);
        if q.complete(&response) != Ok((0, true)) || !q.has_space() {
            return TestResult::Fail("wrapped completion lost TX credit");
        }
        if let Err(error) = q.send(&mut Mmio, &[0; 24], 24, None) {
            if error == "iwlwifi DMA allocation failed" {
                return TestResult::Skip("iwlwifi fixture DMA allocation failed");
            }
            return TestResult::Fail(error);
        }
        if q.has_space() || q.pending.iter().flatten().count() != DEPTH - 1 {
            return TestResult::Fail("TX credit was consumed more than once");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/runtime",
        smoke_tx_credit_requires_valid_completion_across_wrap
    );
}
