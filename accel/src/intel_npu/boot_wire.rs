// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2020-2026 Intel Corporation
// SPDX-FileCopyrightText: NARF contributors
// Linux v7.4-rc6 drivers/accel/ivpu/{ivpu_fw.c,vpu_boot_api.h,ivpu_ipc.h,
// ivpu_ipc.c,vpu_jsm_api.h,ivpu_jsm_msg.c,ivpu_job.c}.
// NARF implementation written 2026-12-13 for accel/src/intel_npu.rs.
// Linux kernel credits: see LICENSES.md.

//! Cold boot parameters, IPC records and the single OS-scheduled job queue.

pub(super) const PAGE: usize = 4096;
pub(super) const IPC_BYTES: usize = 16 * 1024;
pub(super) const SHARED_BASE: u32 = 0x9000_0000;
pub(super) const SHARED_BYTES: u32 = 256 * 1024 * 1024;
pub(super) const RX_BASE: u32 = SHARED_BASE;
pub(super) const TX_BASE: u32 = RX_BASE + IPC_BYTES as u32;
pub(super) const JOB_QUEUE: u32 = TX_BASE + IPC_BYTES as u32;
pub(super) const CRITICAL_TRACE: u32 = JOB_QUEUE + PAGE as u32;
pub(super) const CRITICAL_BYTES: usize = 512 * 1024;
pub(super) const VERBOSE_TRACE: u32 = CRITICAL_TRACE + CRITICAL_BYTES as u32;
pub(super) const VERBOSE_BYTES: usize = 1024 * 1024;
pub(super) const SHAVE_BASE: u32 = VERBOSE_TRACE + VERBOSE_BYTES as u32;

pub(super) const HEADER_BYTES: usize = 64;
pub(super) const JSM_BYTES: usize = 128;
pub(super) const TX_BYTES: usize = HEADER_BYTES + JSM_BYTES;
pub(super) const BOOT_CHANNEL: u16 = 0x3ff;
pub(super) const BOOT_MARKER: u32 = 0x424f_4f54;
pub(super) const CONTROL_CHANNEL: u16 = 0;
pub(super) const JOB_CHANNEL: u16 = 11;
pub(super) const REGISTER_DOORBELL: u32 = 0x1102;
pub(super) const DOORBELL_REGISTERED: u32 = 0x2202;
pub(super) const JOB_DONE: u32 = 0x2100;
pub(super) const DOORBELL: u32 = 1;
pub(super) const JOB_SSID: u16 = 2;

pub(super) fn hardware_job_id(id: u64) -> u32 {
    u32::from(JOB_SSID) << 8 | ((id - 1) % 255 + 1) as u32
}

pub(super) const QUEUE_WORDS: usize = 64;
pub(super) const JOB_BYTES: usize = 64;
pub(super) const JOB_SLOTS: u32 = ((PAGE - QUEUE_WORDS) / JOB_BYTES) as u32;

/// Translate an RX FIFO pointer to its buffer offset. Header and JSM
/// message records are in separate halves of the shared receive buffer.
pub(super) fn receive_offset(address: u32, payload: bool) -> Option<usize> {
    let offset = address.checked_sub(RX_BASE)? as usize;
    let half = IPC_BYTES / 2;
    let range = if payload {
        half..=IPC_BYTES - JSM_BYTES
    } else {
        0..=half - HEADER_BYTES
    };
    (offset.is_multiple_of(HEADER_BYTES) && range.contains(&offset)).then_some(offset)
}

#[derive(Clone, Copy, Debug)]
pub(super) struct BootParams {
    pub bus: u8,
    pub device_id: u16,
    pub revision: u8,
    pub disabled_tiles: u32,
    pub ratios: [u8; 3],
    pub wall_micros: u64,
    pub shave: bool,
}

impl BootParams {
    pub fn encode(self) -> [u8; PAGE] {
        let mut bytes = [0; PAGE];
        // Packed struct vpu_boot_params: firmware's OS scheduler and cold
        // boot mode are both zero. Reserved fields remain zero.
        for (offset, value) in [
            (0x000, 0x10000),
            (0x004, u32::from(self.bus)),
            (0x054, 38_400_000),
            (0x108, (IPC_BYTES / 2) as u32),
            (0x114, SHARED_BYTES),
            (0x120, (IPC_BYTES / 2) as u32),
            (0x130, 1),
            (0x200, 32),
            (0x204, 33),
            (0x304, u32::from(self.revision)),
            (0x320, u32::from(self.ratios[0])),
            (0x324, u32::from(self.ratios[2])),
            (0x328, 5),
            (0x34c, CRITICAL_BYTES as u32),
            (0x358, VERBOSE_BYTES as u32),
            (0x364, 2),
            (0x38c, u32::from(self.ratios[1])),
            (0x39c, 1),
        ] {
            put32(&mut bytes, offset, value);
        }
        for (offset, value) in [
            (0x100, u64::from(RX_BASE)),
            (0x10c, u64::from(SHARED_BASE)),
            (0x118, u64::from(RX_BASE) + (IPC_BYTES / 2) as u64),
            (0x144, if self.shave { u64::from(SHAVE_BASE) } else { 0 }),
            (0x308, u64::from(self.device_id)),
            (0x310, u64::from(self.disabled_tiles)),
            (0x344, u64::from(CRITICAL_TRACE)),
            (0x350, u64::from(VERBOSE_TRACE)),
            (0x368, u64::MAX),
            (0x370, 1),
            (0x3b0, self.wall_micros),
        ] {
            put64(&mut bytes, offset, value);
        }
        // NN cache region, starting at NPU VA 0x8000_0000.
        bytes[0x136] = 1;
        bytes[0x137] = 1;
        bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IpcHeader {
    pub payload: u32,
    pub bytes: u32,
    pub channel: u16,
}

impl IpcHeader {
    pub fn decode(bytes: &[u8; HEADER_BYTES]) -> Option<Self> {
        (bytes[12] == 1).then(|| Self {
            payload: word(bytes, 0),
            bytes: word(bytes, 4),
            channel: u16::from_le_bytes([bytes[8], bytes[9]]),
        })
    }

    pub fn firmware_ready(self) -> bool {
        self.channel == BOOT_CHANNEL && self.payload == BOOT_MARKER
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Jsm {
    pub kind: u32,
    pub request: u32,
    pub result: u32,
    pub job: u32,
    pub job_status: u32,
}

impl Jsm {
    pub fn decode(bytes: &[u8; JSM_BYTES]) -> Self {
        Self {
            kind: word(bytes, 8),
            request: word(bytes, 16),
            result: word(bytes, 20),
            job: word(bytes, 0x28),
            job_status: word(bytes, 0x2c),
        }
    }
}

pub(super) fn register_doorbell(request: u32) -> [u8; TX_BYTES] {
    let mut bytes = [0; TX_BYTES];
    put32(&mut bytes, 0, TX_BASE + HEADER_BYTES as u32);
    put32(&mut bytes, 4, JSM_BYTES as u32);
    bytes[11] = 1; // VPU is the destination node.
    bytes[12] = 1; // IPC buffer allocated.
    put32(&mut bytes, HEADER_BYTES + 8, REGISTER_DOORBELL);
    put32(&mut bytes, HEADER_BYTES + 12, 1); // JSM buffer allocated.
    put32(&mut bytes, HEADER_BYTES + 16, request);
    put32(&mut bytes, HEADER_BYTES + 32, DOORBELL);
    put64(&mut bytes, HEADER_BYTES + 40, u64::from(JOB_QUEUE));
    put32(&mut bytes, HEADER_BYTES + 48, PAGE as u32);
    put32(&mut bytes, HEADER_BYTES + 52, u32::from(JOB_SSID));
    bytes
}

pub(super) fn job_entry(address: u64, job: u32) -> [u8; JOB_BYTES] {
    let mut bytes = [0; JOB_BYTES];
    put64(&mut bytes, 0, address);
    put32(&mut bytes, 8, job);
    bytes
}

pub(super) fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("fixed wire field"),
    )
}

pub(super) fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(super) fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_boot_layout_matches_the_firmware_abi() {
        let params = BootParams {
            bus: 0,
            device_id: 0xb03e,
            revision: 1,
            disabled_tiles: 0,
            ratios: [4, 12, 32],
            wall_micros: 42,
            shave: false,
        }
        .encode();
        assert_eq!(&params[..4], &[0, 0, 1, 0]);
        assert_eq!(
            &params[0x100..0x10c],
            &[0, 0, 0, 0x90, 0, 0, 0, 0, 0, 0x20, 0, 0]
        );
        assert_eq!(&params[0x308..0x30c], &[0x3e, 0xb0, 0, 0]);
        assert_eq!(&params[0x470..0x474], &[0; 4]);
    }

    #[test]
    fn ipc_requires_an_allocated_boot_header() {
        let mut bytes = [0; HEADER_BYTES];
        bytes[..4].copy_from_slice(b"TOOB");
        bytes[8..10].copy_from_slice(&[0xff, 3]);
        assert_eq!(IpcHeader::decode(&bytes), None);
        bytes[12] = 1;
        assert!(IpcHeader::decode(&bytes).unwrap().firmware_ready());
        bytes[8] = 0;
        assert!(!IpcHeader::decode(&bytes).unwrap().firmware_ready());
    }

    #[test]
    fn fifo_addresses_cannot_cross_receive_regions() {
        let payload = RX_BASE + 8192;
        assert_eq!(receive_offset(RX_BASE - 64, false), None);
        assert_eq!(receive_offset(payload - 64, false), Some(8128));
        assert_eq!(receive_offset(payload - 64, true), None);
        assert_eq!(receive_offset(payload, false), None);
        assert_eq!(receive_offset(payload, true), Some(8192));
        assert_eq!(receive_offset(payload + 1, true), None);
        assert_eq!(receive_offset(RX_BASE + 16256, true), Some(16256));
        assert_eq!(receive_offset(RX_BASE + 16320, true), None);
    }

    #[test]
    fn doorbell_uses_an_isolated_os_scheduler_context() {
        let packet = register_doorbell(7);
        assert_eq!(&packet[..8], &[0x40, 0x40, 0, 0x90, 0x80, 0, 0, 0]);
        assert_eq!(&packet[72..76], &[2, 0x11, 0, 0]);
        assert_eq!(
            &packet[104..116],
            &[0, 0x80, 0, 0x90, 0, 0, 0, 0, 0, 0x10, 0, 0]
        );
        assert_eq!(&packet[116..120], &[2, 0, 0, 0]);
        assert_eq!(
            &job_entry(0x1_0000_0000, 6)[..12],
            &[0, 0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 0]
        );
    }
}
