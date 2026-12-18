// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-scsi device configuration codec (#4106 remainder).
//!
//! The scsi class uses `cmdq[0]` only and ignores the config
//! space's queue/segment limits. This module decodes
//! `struct virtio_scsi_config` (virtio spec §5.6.4) and derives
//! the queue plan Linux `drivers/scsi/virtio_scsi.c` uses:
//! one control queue, one event queue, then `num_queues` command
//! queues, with segment/sector limits clamped to what the host
//! can actually submit. Wiring the extra command queues into the
//! class driver and the hotplug event feature remain the
//! remainder.

/// Size of `struct virtio_scsi_config` on the wire.
pub const CONFIG_LEN: usize = 36;
/// Control queue index.
pub const CTRL_Q: u32 = 0;
/// Event queue index.
pub const EVENT_Q: u32 = 1;
/// First command queue index.
pub const FIRST_CMD_Q: u32 = 2;

/// Decoded `virtio_scsi_config`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScsiConfig {
    /// Number of command queues the device offers.
    pub num_queues: u32,
    /// Max scatter-gather segments per request.
    pub seg_max: u32,
    /// Max sectors per request.
    pub max_sectors: u32,
    /// Commands per LUN.
    pub cmd_per_lun: u32,
    /// Event buffer size.
    pub event_info_size: u32,
    /// Sense buffer size.
    pub sense_size: u32,
    /// CDB size.
    pub cdb_size: u32,
    /// Max channel number.
    pub max_channel: u16,
    /// Max target number.
    pub max_target: u16,
    /// Max LUN.
    pub max_lun: u32,
}

fn le32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn le16(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

/// Decode the config space. Short reads refuse; zero queue or
/// segment counts are a broken device, not a plan.
pub fn decode(data: &[u8]) -> Option<ScsiConfig> {
    if data.len() < CONFIG_LEN {
        return None;
    }
    let cfg = ScsiConfig {
        num_queues: le32(data, 0),
        seg_max: le32(data, 4),
        max_sectors: le32(data, 8),
        cmd_per_lun: le32(data, 12),
        event_info_size: le32(data, 16),
        sense_size: le32(data, 20),
        cdb_size: le32(data, 24),
        max_channel: le16(data, 28),
        max_target: le16(data, 30),
        max_lun: le32(data, 32),
    };
    if cfg.num_queues == 0 || cfg.seg_max == 0 || cfg.cdb_size == 0 {
        return None;
    }
    Some(cfg)
}

/// The queue/limit plan derived from a config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuePlan {
    /// Command queues to set up (device offer clamped to host).
    pub cmd_queues: u32,
    /// Total virtqueues including control + event.
    pub total_queues: u32,
    /// Segments per request after clamping.
    pub seg_max: u32,
    /// Sectors per request after clamping (0 = host default).
    pub max_sectors: u32,
}

/// Derive the plan. `host_cmd_queues` is how many command queues
/// the host side can drive; `host_seg_max` its SG limit. Linux
/// never sets up more queues than the device offers, and treats
/// `max_sectors == 0` as "no device limit".
pub fn plan(cfg: &ScsiConfig, host_cmd_queues: u32, host_seg_max: u32) -> QueuePlan {
    let cmd_queues = cfg.num_queues.min(host_cmd_queues.max(1));
    QueuePlan {
        cmd_queues,
        total_queues: cmd_queues + FIRST_CMD_Q,
        seg_max: cfg.seg_max.min(host_seg_max.max(1)),
        max_sectors: cfg.max_sectors,
    }
}

/// Index of command queue `n` in the device queue space.
pub fn cmd_queue_index(n: u32) -> u32 {
    FIRST_CMD_Q + n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire() -> [u8; CONFIG_LEN] {
        let mut d = [0u8; CONFIG_LEN];
        let put32 = |d: &mut [u8; CONFIG_LEN], at: usize, v: u32| {
            d[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };
        put32(&mut d, 0, 4); // num_queues
        put32(&mut d, 4, 128); // seg_max
        put32(&mut d, 8, 1024); // max_sectors
        put32(&mut d, 12, 32); // cmd_per_lun
        put32(&mut d, 16, 8); // event_info_size
        put32(&mut d, 20, 96); // sense_size
        put32(&mut d, 24, 32); // cdb_size
        d[28..30].copy_from_slice(&0u16.to_le_bytes());
        d[30..32].copy_from_slice(&255u16.to_le_bytes());
        put32(&mut d, 32, 16383); // max_lun
        d
    }

    #[test]
    fn decode_fields() {
        let cfg = decode(&wire()).expect("valid");
        assert_eq!(cfg.num_queues, 4);
        assert_eq!(cfg.seg_max, 128);
        assert_eq!(cfg.max_target, 255);
        assert_eq!(cfg.max_lun, 16383);
    }

    #[test]
    fn broken_configs_refused() {
        assert!(decode(&wire()[..20]).is_none());
        let mut d = wire();
        d[0..4].copy_from_slice(&0u32.to_le_bytes());
        assert!(decode(&d).is_none(), "zero queues");
    }

    #[test]
    fn plan_clamps_to_host() {
        let cfg = decode(&wire()).expect("valid");
        let p = plan(&cfg, 2, 64);
        assert_eq!(p.cmd_queues, 2);
        assert_eq!(p.total_queues, 4);
        assert_eq!(p.seg_max, 64);
        assert_eq!(cmd_queue_index(0), 2);
        assert_eq!(cmd_queue_index(3), 5);
        let p = plan(&cfg, 0, 0);
        assert_eq!(p.cmd_queues, 1, "at least one command queue");
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
pub mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_scsi_config() -> TestResult {
        let mut d = [0u8; CONFIG_LEN];
        d[0..4].copy_from_slice(&2u32.to_le_bytes());
        d[4..8].copy_from_slice(&64u32.to_le_bytes());
        d[24..28].copy_from_slice(&32u32.to_le_bytes());
        match decode(&d) {
            Some(cfg) if plan(&cfg, 8, 128).total_queues == 4 => TestResult::Pass,
            _ => TestResult::Fail("virtio-scsi config decode/plan wrong"),
        }
    }
    kernel_test_in!("drivers/virtio", smoke_scsi_config);
}
