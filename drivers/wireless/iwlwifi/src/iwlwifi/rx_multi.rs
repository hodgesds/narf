// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Retained RFH_QUEUE_CONFIG v1 and RSS_CONFIG v1 wire contracts.
//! Linux fw/init.c::iwl_configure_rxq and mld/fw.c::iwl_mld_send_rss_cfg_cmd.
//! Callers must retain every DMA allocation through terminal stop proof;
//! these wire bytes supply no PCI, firmware or receive-epoch authority.
use super::boot_context::{put32, put64};
use alloc::{vec, vec::Vec};

pub(super) struct QueueDma {
    pub queue: u8,
    pub status: u64,
    pub free: u64,
    pub used: u64,
    pub free_write: u32,
    /// Ring slots of this queue (`rx_rfh::CompletionFormat::rx_depth`):
    /// the initial write index must stay inside it.
    pub depth: u16,
}
/// Additional queues only: queue0 is already in the native context.
/// Queue numbering is consecutive, bounded by the source sync sender mask.
pub(super) fn queue_configuration(queues: &[QueueDma]) -> Result<Vec<u8>, &'static str> {
    if queues.is_empty() || queues.len() > 15 {
        return Err("RFH additional queue count outside native profile");
    }
    let mut bytes = vec![0; 4 + 32 * queues.len()];
    bytes[0] = queues.len() as u8;
    for (index, queue) in queues.iter().enumerate() {
        if usize::from(queue.queue) != index + 1
            || queue.status == 0
            || queue.status & 7 != 0
            || queue.free == 0
            || queue.free & 0xfff != 0
            || queue.used == 0
            || queue.used & 0xfff != 0
            || queue.free_write >= u32::from(queue.depth)
            || queue.free_write & 7 != 0
        {
            return Err("RFH queue identity, retained DMA geometry or initial index");
        }
        let at = 4 + 32 * index;
        bytes[at] = queue.queue;
        // Linux's zeroed v1 payload leaves enable/reserved at0.
        put64(&mut bytes, at + 4, queue.status);
        put64(&mut bytes, at + 12, queue.free);
        put64(&mut bytes, at + 20, queue.used);
        put32(&mut bytes, at + 28, queue.free_write);
    }
    Ok(bytes)
}
/// A caller supplies a fresh native RSS key from the existing secure RNG.
/// Queue0 remains fallback; all six source-defined IP hash classes use the
/// exact same flow indirection. No key is derived from clocks or addresses.
pub(super) fn rss_configuration(queues: u8, key: &[u8; 40]) -> Result<[u8; 176], &'static str> {
    if !(2..=16).contains(&queues) {
        return Err("RSS needs a fallback and at least one additional RFH queue");
    }
    let mut bytes = [0; 176];
    put32(&mut bytes, 0, 1);
    bytes[4] = 0x3f;
    bytes[8..48].copy_from_slice(key);
    for (index, queue) in bytes[48..].iter_mut().enumerate() {
        *queue = 1 + (index % usize::from(queues - 1)) as u8;
    }
    Ok(bytes)
}

/// Total RX queues (fallback queue 0 plus RSS data queues) for an online
/// CPU count, following Linux's queue-count rule
/// (`iwl_pcie_set_interrupt_capa`, `pcie/trans.c:1615-1664`,
/// torvalds/linux `fe6ff8d5`, v7.4-rc5): `max_irqs =
/// min(num_online_cpus() + 2, IWL_MAX_RX_HW_QUEUES)` (16,
/// `iwl-trans.h:278`), and with the full vector allocation `num_rxqs =
/// num_irqs - 1`, i.e. one queue per online CPU plus the fallback. Two
/// NARF-side bounds differ from Linux's arithmetic. The floor is 3, not 2:
/// the validated 3-queue configuration stays the minimum, so a 1-2 CPU
/// machine keeps today's behaviour instead of dropping to Linux's 2. The
/// cap is the hardware max 16, not Linux's 15: Linux's 15 is the
/// `def_irq` vector reservation, and NARF routes every queue to the single
/// retained RX vector (per-queue vectors are a separate issue), so no
/// vector is reserved. The count is decided once at probe time
/// (`Hardware::new`) and survives firmware restarts; Linux likewise fixes
/// `num_rxqs` at probe and does not resize it on CPU hotplug.
pub(super) const fn receive_queue_count_for(cpus: u32) -> u8 {
    let added = cpus.saturating_add(1);
    let scaled = if added < 16 { added } else { 16 };
    if scaled < 3 {
        3
    } else {
        scaled as u8
    }
}

/// Correlated all-queue prefix proof. `queue` in observe comes from the
/// retained RFH ring that copied the packet, never from firmware payload.
/// A command ACK, an empty queue or one queue's marker cannot release DMA
/// or reopen receive admission for the other queues.
pub(super) struct Prefix {
    cookie: u32,
    waiting: u16,
    baid: Option<u8>,
    sync: bool,
}
impl Prefix {
    pub fn new(queues: u8, cookie: u32, baid: Option<u8>) -> Result<Self, &'static str> {
        Self::with_sync(queues, cookie, baid, false)
    }
    /// MVM's internal notification contains sync1; MLD uses sync0.
    /// The profile is a firmware wire fact, not receive/RF authority.
    pub fn gen2(queues: u8, cookie: u32, baid: Option<u8>) -> Result<Self, &'static str> {
        Self::with_sync(queues, cookie, baid, true)
    }
    fn with_sync(
        queues: u8,
        cookie: u32,
        baid: Option<u8>,
        sync: bool,
    ) -> Result<Self, &'static str> {
        if !(1..=16).contains(&queues) || cookie == 0 || baid.is_some_and(|id| id >= 32) {
            return Err("native RFH prefix identity or queue count");
        }
        Ok(Self {
            cookie,
            waiting: ((1u32 << queues) - 1) as u16,
            baid,
            sync,
        })
    }
    pub fn mask(&self) -> u16 {
        self.waiting
    }
    pub fn observe(&mut self, queue: u8, body: &[u8]) -> Result<bool, &'static str> {
        let count = if self.baid.is_some() { 12 } else { 8 };
        if queue >= 16
            || body.len() != count + 4
            || body[..8]
                != [
                    count as u8,
                    0,
                    0,
                    0,
                    u8::from(self.baid.is_some()),
                    0,
                    u8::from(self.sync),
                    0,
                ]
        {
            return Err("native all-RFH marker queue or wire extent/type");
        }
        if u32::from_le_bytes(body[8..12].try_into().unwrap()) != self.cookie {
            return Ok(false);
        }
        if self
            .baid
            .is_some_and(|id| body[12..16] != u32::from(id).to_le_bytes())
        {
            return Err("native all-RFH marker BAID mismatch");
        }
        let bit = 1u16 << queue;
        if self.waiting & bit == 0 {
            return Err("native RFH marker repeated or outside retained queue set");
        }
        self.waiting &= !bit;
        Ok(self.waiting == 0)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn smoke_rfh_rss_native_literals_and_exact_all_queue_prefix() -> TestResult {
        let queues = [
            QueueDma {
                queue: 1,
                status: 0x11000,
                free: 0x12000,
                used: 0x13000,
                free_write: 504,
                depth: 512,
            },
            QueueDma {
                queue: 2,
                status: 0x21000,
                free: 0x22000,
                used: 0x23000,
                free_write: 504,
                depth: 512,
            },
        ];
        let bytes = queue_configuration(&queues).unwrap();
        // The initial write index is bounded by the queue's own depth,
        // not the old uniform 512: an AX210 queue publishes 4088, a
        // Bz queue 8184, and a write index at the depth itself is rejected.
        let deep = [QueueDma {
            queue: 1,
            status: 0x11000,
            free: 0x12000,
            used: 0x13000,
            free_write: 4088,
            depth: 4096,
        }];
        if queue_configuration(&deep).is_err()
            || queue_configuration(&[QueueDma {
                queue: 1,
                status: 0x11000,
                free: 0x12000,
                used: 0x13000,
                free_write: 4096,
                depth: 4096,
            }])
            .is_ok()
        {
            return TestResult::Fail("RFH queue write index must be bounded by its own ring depth");
        }
        let key = core::array::from_fn(|i| i as u8 + 1);
        let rss = rss_configuration(3, &key).unwrap();
        if bytes.len() != 68
            || bytes[..8] != [2, 0, 0, 0, 1, 0, 0, 0]
            || bytes[8..16] != 0x11000u64.to_le_bytes()
            || bytes[16..24] != 0x12000u64.to_le_bytes()
            || bytes[24..32] != 0x13000u64.to_le_bytes()
            || bytes[32..36] != 504u32.to_le_bytes()
            || bytes[36..40] != [2, 0, 0, 0]
            || rss[..8] != [1, 0, 0, 0, 0x3f, 0, 0, 0]
            || rss[8..48] != key
            || rss[48..]
                .iter()
                .enumerate()
                .any(|(i, q)| *q != 1 + (i % 2) as u8)
        {
            return TestResult::Fail(
                "RFH/RSS native v1 literal extent, addresses, flags or indirection",
            );
        }
        let mut prefix = Prefix::new(3, 0x12345678, Some(3)).unwrap();
        let mut marker = [12, 0, 0, 0, 1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 3, 0, 0, 0];
        marker[8] = 0x77;
        if prefix.observe(2, &marker) != Ok(false) || prefix.mask() != 7 {
            return TestResult::Fail("stale RFH marker changed prefix ownership");
        }
        marker[8] = 0x78;
        if prefix.observe(2, &marker) != Ok(false)
            || prefix.mask() != 3
            || prefix.observe(2, &marker).is_ok()
            || prefix.mask() != 3
            || prefix.observe(0, &marker) != Ok(false)
            || prefix.mask() != 2
            || prefix.observe(1, &marker) != Ok(true)
            || prefix.mask() != 0
        {
            return TestResult::Fail("RFH prefix accepted a duplicate or one queue as all queues");
        }
        TestResult::Pass
    }
    fn smoke_receive_queue_count_scales_with_cpus_and_sixteen_queue_wire() -> TestResult {
        // Linux's rule (`iwl_pcie_set_interrupt_capa`, torvalds/linux
        // `fe6ff8d5`): one queue per online CPU plus the fallback, capped
        // at the 16-queue hardware max, with NARF's 3-queue floor.
        for (cpus, want) in [
            (0, 3),
            (1, 3),
            (2, 3),
            (3, 4),
            (7, 8),
            (8, 9),
            (14, 15),
            (15, 16),
            (16, 16),
            (64, 16),
        ] {
            if receive_queue_count_for(cpus) != want {
                return TestResult::Fail("RSS queue count does not scale with CPUs (cap 16)");
            }
        }
        let key = core::array::from_fn(|i| i as u8 + 1);
        let rss = rss_configuration(16, &key).unwrap();
        if rss[..8] != [1, 0, 0, 0, 0x3f, 0, 0, 0]
            || rss[8..48] != key
            || rss[48..]
                .iter()
                .enumerate()
                .any(|(i, q)| *q != 1 + (i % 15) as u8)
            || rss_configuration(1, &key).is_ok()
            || rss_configuration(17, &key).is_ok()
        {
            return TestResult::Fail("RSS 16-queue indirection or queue-count bound");
        }
        let mut queues = Vec::new();
        for queue in 1..=15u8 {
            queues.push(QueueDma {
                queue,
                status: 0x11000 + u64::from(queue) * 0x1000,
                free: 0x12000 + u64::from(queue) * 0x1000,
                used: 0x13000 + u64::from(queue) * 0x1000,
                free_write: 504,
                depth: 512,
            });
        }
        let bytes = queue_configuration(&queues).unwrap();
        if bytes.len() != 4 + 32 * 15
            || bytes[0] != 15
            || bytes[4 + 32 * 14] != 15
            || queue_configuration(&{
                let mut all = queues;
                all.push(QueueDma {
                    queue: 16,
                    status: 0x21000,
                    free: 0x22000,
                    used: 0x23000,
                    free_write: 504,
                    depth: 512,
                });
                all
            })
            .is_ok()
        {
            return TestResult::Fail("RFH 16-queue configuration extent or bound");
        }
        let mut prefix = Prefix::new(16, 0x12345678, None).unwrap();
        let marker = [8, 0, 0, 0, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12];
        if prefix.mask() != 0xffff
            || prefix.observe(0, &marker) != Ok(false)
            || prefix.mask() != 0xfffe
            || prefix.observe(0, &marker).is_ok()
            || Prefix::new(17, 0x12345678, None).is_ok()
        {
            return TestResult::Fail("RFH 16-queue all-queue prefix mask or bound");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/iwlwifi/rx_queues",
        smoke_rfh_rss_native_literals_and_exact_all_queue_prefix
    );
    kernel_test_in!(
        "drivers/wireless/iwlwifi/rx_queues",
        smoke_receive_queue_count_scales_with_cpus_and_sixteen_queue_wire
    );
}
