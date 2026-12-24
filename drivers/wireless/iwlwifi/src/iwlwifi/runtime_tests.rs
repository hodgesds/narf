// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use crate::iwlwifi::{regs, transport};
use narf_kernel_test::{kernel_test_in, TestResult};

#[derive(Default)]
struct Mmio {
    writes: Vec<(u32, u32)>,
    read: u32,
}
impl IwlMmio for Mmio {
    fn read(&mut self, _: u32) -> u32 {
        self.read
    }
    fn write(&mut self, register: u32, value: u32) {
        self.writes.push((register, value));
    }
}

fn smoke_ax210_peripheral_write_width() -> TestResult {
    let mut mmio = Mmio::default();
    transport::prph_write_ax210(&mut mmio, 0xd05c04, 1 << 20);
    if mmio.writes.as_slice()
        != [
            (regs::HBUS_TARG_PRPH_WADDR, 0x03d05c04),
            (regs::HBUS_TARG_PRPH_WDAT, 1 << 20),
        ]
    {
        return TestResult::Fail("PNVM doorbell requires a 32-bit peripheral write");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_ax210_peripheral_write_width
);

fn smoke_command_dma_lifecycle() -> TestResult {
    let Ok(mut q) = CommandQueue::new() else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    let mut mmio = Mmio::default();
    let sequence = match q.send(&mut mmio, 1, 0x0d, 18, &[7; 64]) {
        Ok(sequence) => sequence,
        Err("iwlwifi DMA allocation failed") => {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        }
        Err(error) => return TestResult::Fail(error),
    };
    let mut header = rx::RxPacketHeader {
        len_n_flags: 4,
        cmd: 0x0d,
        group_id: 1,
        sequence: sequence | 0x8000,
    };
    if q.complete(header) != Ok(false) || q.pending[0].is_none() {
        return TestResult::Fail("notification freed command DMA");
    }
    header.sequence = sequence;
    header.cmd = 0x0e;
    if q.complete(header).is_ok() || q.pending[0].is_none() {
        return TestResult::Fail("wrong command reclaimed DMA");
    }
    header.cmd = 0x0d;
    if q.complete(header) != Ok(true) || q.pending[0].is_some() || q.complete(header).is_ok() {
        return TestResult::Fail("command reclaim lifecycle");
    }
    // Hardware pointer wraps at 65536, DMA slot at 128, response at 256.
    q.write = u16::MAX;
    let sequence = match q.send(&mut mmio, 1, 0x0d, 18, &[]) {
        Ok(sequence) => sequence,
        Err("iwlwifi DMA allocation failed") => {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        }
        Err(error) => return TestResult::Fail(error),
    };
    if sequence != 255 || q.pending[127].is_none() || q.write != 0 {
        return TestResult::Fail("command index wrap");
    }
    header.sequence = 255;
    if q.complete(header) != Ok(true) {
        return TestResult::Fail("wrapped response");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_command_dma_lifecycle
);

fn smoke_command_queue_backpressure() -> TestResult {
    let Ok(mut q) = CommandQueue::new() else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    let mut mmio = Mmio::default();
    for _ in 0..COMMAND_DEPTH - 1 {
        if let Err(error) = q.send(&mut mmio, 1, 8, 1, &[]) {
            if error == "iwlwifi DMA allocation failed" {
                return TestResult::Skip("iwlwifi fixture DMA allocation failed");
            }
            return TestResult::Fail(error);
        }
    }
    let before = mmio.writes.len();
    if q.send(&mut mmio, 1, 8, 1, &[]).is_ok() || mmio.writes.len() != before {
        return TestResult::Fail("full queue published another command");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_command_queue_backpressure
);

fn smoke_rx_packet_length_and_alignment() -> TestResult {
    let mut bytes = [0; 128];
    // Firmware length includes the 4-byte command header, not len_n_flags.
    boot_context::put32(&mut bytes, 0, 7);
    bytes[4] = 1;
    bytes[8..11].copy_from_slice(&[0xaa, 0xbb, 0xcc]);
    boot_context::put32(&mut bytes, 64, 4);
    bytes[68] = 4;
    let parsed = packets(&bytes);
    if parsed.malformed
        || parsed.packets.len() != 2
        || parsed.packets[0].payload != [0xaa, 0xbb, 0xcc]
        || !parsed.packets[1].payload.is_empty()
    {
        return TestResult::Fail("RX length/alignment convention");
    }
    // Linux `iwl_pcie_rx_handle_rb` breaks out of the per-RB loop on a
    // malformed length: the RB truncates, it does not fail the drain.
    boot_context::put32(&mut bytes, 0, 3);
    let parsed = packets(&bytes);
    if !parsed.malformed || !parsed.packets.is_empty() {
        return TestResult::Fail("short command header not dropped as malformed");
    }
    boot_context::put32(&mut bytes, 0, 128);
    let parsed = packets(&bytes);
    if !parsed.malformed || !parsed.packets.is_empty() {
        return TestResult::Fail("overlong packet not dropped as malformed");
    }
    // A good packet ahead of the malformed length is still delivered.
    boot_context::put32(&mut bytes, 0, 7);
    boot_context::put32(&mut bytes, 64, 3);
    let parsed = packets(&bytes);
    if !parsed.malformed
        || parsed.packets.len() != 1
        || parsed.packets[0].payload != [0xaa, 0xbb, 0xcc]
    {
        return TestResult::Fail("malformed RB tail discarded good packets");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_rx_packet_length_and_alignment
);

fn smoke_rfh_dma_out_of_order_and_repost() -> TestResult {
    for format in [
        rx_rfh::CompletionFormat::Ax210,
        rx_rfh::CompletionFormat::Bz,
    ] {
        let Ok(mut q) = ReceiveQueue::new(format) else {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        };
        let mut mmio = Mmio::default();
        q.publish(&mut mmio).unwrap();
        // The initial publication rounds the posted prefix down to a
        // multiple of eight within this format's ring depth.
        if q.advertised != (q.depth() - 1) & !7 {
            return TestResult::Fail("initial RX publication granularity");
        }
        for (slot, tag) in [7u16, 2].into_iter().enumerate() {
            let mut completion = [0; 32];
            boot_context::put16(
                &mut completion,
                if format == rx_rfh::CompletionFormat::Bz {
                    0
                } else {
                    4
                },
                tag,
            );
            write_dma(&q.used, slot * format.size(), &completion[..format.size()]);
            let mut packet = [0; 9];
            boot_context::put32(&mut packet, 0, 5);
            packet[4] = 1;
            packet[8] = tag as u8;
            write_dma(&q.buffers[tag as usize - 1], 0, &packet);
        }
        // Hardware write-back includes wrap bits, masked to ring depth:
        // one full ring plus two slots reads back as closed index 2.
        write_dma(&q.status, 0, &(q.depth() as u16 + 2).to_le_bytes());
        let packets = q.drain(&mut mmio).unwrap();
        if packets.len() != 2 || packets[0].payload != [7] || packets[1].payload != [2] {
            return TestResult::Fail("RFH assumed descriptor order instead of tags");
        }
        if q.read != 2 || q.write != 1 || q.advertised != 0 {
            return TestResult::Fail("RX refill wrap");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_rfh_dma_out_of_order_and_repost
);

fn smoke_rfh_malformed_rb_skipped_not_fatal() -> TestResult {
    let Ok(mut q) = ReceiveQueue::new(rx_rfh::CompletionFormat::Ax210) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    let mut mmio = Mmio::default();
    q.publish(&mut mmio).unwrap();
    // Three completions in ring order: good, malformed length, good.
    // Linux skips the malformed RB and keeps receiving; the drain must
    // return both good packets, count the drop, and still restock.
    for (slot, tag, length) in [(0usize, 7u16, 5u32), (1, 2, 3), (2, 5, 5)] {
        let mut completion = [0; 32];
        boot_context::put16(&mut completion, 4, tag);
        write_dma(
            &q.used,
            slot * q.format.size(),
            &completion[..q.format.size()],
        );
        let mut packet = [0; 9];
        boot_context::put32(&mut packet, 0, length);
        packet[4] = 1;
        packet[8] = tag as u8;
        write_dma(&q.buffers[tag as usize - 1], 0, &packet);
    }
    write_dma(&q.status, 0, &3u16.to_le_bytes());
    let drained = match q.drain(&mut mmio) {
        Ok(drained) => drained,
        Err(error) => return TestResult::Fail(error),
    };
    if drained.len() != 2 || drained[0].payload != [7] || drained[1].payload != [5] {
        return TestResult::Fail("malformed RB took good packets with it");
    }
    if q.malformed_rbs() != 1 || q.read != 3 {
        return TestResult::Fail("malformed RB not counted/consumed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_rfh_malformed_rb_skipped_not_fatal
);

fn smoke_rfh_rx_ring_depth_is_linux_num_rbds() -> TestResult {
    // Linux `iwl_trans_get_num_rbds` at v7.4-rc5, per completion format:
    // Qu (AX200/AX201) 2048, AX210 4096, Bz/Sc 8192. Each queue posts
    // depth - 1 buffers and publishes the 8-rounded prefix.
    for (format, depth) in [
        (rx_rfh::CompletionFormat::Qu, 2048),
        (rx_rfh::CompletionFormat::Ax210, 4096),
        (rx_rfh::CompletionFormat::Bz, 8192),
    ] {
        let Ok(mut q) = ReceiveQueue::new(format) else {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        };
        if q.depth() != depth || q.buffers.len() != depth - 1 {
            return TestResult::Fail("RX queue depth must match Linux num_rbds");
        }
        let mut mmio = Mmio::default();
        q.publish(&mut mmio).unwrap();
        if q.advertised != (depth - 1) & !7 {
            return TestResult::Fail("RX publication must cover the full ring prefix");
        }
        drop(q);
        // Additional queues advertise the same prefix in RFH_QUEUE_CONFIG.
        let Ok(mut q) = ReceiveQueue::for_queue(format, 1, depth) else {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        };
        q.prepare_configuration().unwrap();
        if q.advertised != (depth - 1) & !7 {
            return TestResult::Fail("RFH configuration must cover the full ring prefix");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_rfh_rx_ring_depth_is_linux_num_rbds
);

fn smoke_tx_completion_bounds_and_wrap() -> TestResult {
    use super::super::data_queue::DataQueue;
    let Ok(mut q) = DataQueue::new() else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    let mut allocation = [0; 8];
    boot_context::put16(&mut allocation, 0, 17);
    boot_context::put16(&mut allocation, 4, u16::MAX);
    q.activate(&allocation).unwrap();
    let mut mmio = Mmio::default();
    let sent = match q.send(&mut mmio, &[0; 36], 24, Some(0x4100)) {
        Ok(sent) => sent,
        Err("iwlwifi DMA allocation failed") => {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        }
        Err(error) => return TestResult::Fail(error),
    };
    if sent != 0 {
        return TestResult::Fail("TX pointer failed to wrap");
    }
    let mut reply = [0; 48];
    reply[0] = 1;
    reply[40] = 1;
    boot_context::put16(&mut reply, 36, 18);
    if q.complete(&reply).is_ok() {
        return TestResult::Fail("wrong TX queue accepted");
    }
    boot_context::put16(&mut reply, 36, 17);
    boot_context::put32(&mut reply, 44, 1);
    if q.complete(&reply).is_ok() {
        return TestResult::Fail("TX completion skipped unowned descriptor");
    }
    boot_context::put32(&mut reply, 44, 0);
    if q.complete(&reply) != Ok((0, true)) || q.complete(&reply).is_ok() {
        return TestResult::Fail("TX completion reclaimed twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_tx_completion_bounds_and_wrap
);

fn smoke_periodic_irq_step_rearms_only_on_real_rx() -> TestResult {
    use crate::iwlwifi::iwl_msix::{
        Causes, MSIX_FH_INT_CAUSES_DATA_QUEUE, MSIX_HW_INT_CAUSES_REG_PERIODIC,
    };
    // Staged coalescing dword: byte 0 is the coalescing timeout
    // programmed by `program_int_coalescing` at RX init (#3003) —
    // the byte writes must preserve it.
    let mut mmio = Mmio {
        read: 0xAABB_CCDD,
        ..Mmio::default()
    };
    // Real RX interrupt (RX queue 0 cause): disable, then re-enable.
    super::Hardware::periodic_irq_step(
        &mut mmio,
        Causes {
            fh: MSIX_FH_INT_CAUSES_DATA_QUEUE & 1,
            hw: 0,
        },
    );
    if mmio.writes.as_slice()
        != [
            (regs::CSR_INT_COALESCING, 0xAABB_00DD),
            (regs::CSR_INT_COALESCING, 0xAABB_FFDD),
        ]
    {
        return TestResult::Fail("real RX IRQ did not DIS then ENA the periodic timer");
    }
    // Bare periodic firing: disable only, no re-arm (one-shot).
    mmio.writes.clear();
    super::Hardware::periodic_irq_step(
        &mut mmio,
        Causes {
            fh: 0,
            hw: MSIX_HW_INT_CAUSES_REG_PERIODIC,
        },
    );
    if mmio.writes.as_slice() != [(regs::CSR_INT_COALESCING, 0xAABB_00DD)] {
        return TestResult::Fail("periodic firing re-armed the timer");
    }
    // Timer-only wake, no causes: nothing written, timer never
    // re-armed by polling.
    mmio.writes.clear();
    super::Hardware::periodic_irq_step(&mut mmio, Causes::default());
    if !mmio.writes.is_empty() {
        return TestResult::Fail("causeless poll wrote the periodic register");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_periodic_irq_step_rearms_only_on_real_rx
);

fn poll<T>(
    future: core::pin::Pin<&mut impl core::future::Future<Output = T>>,
) -> core::task::Poll<T> {
    let result = future.poll(&mut core::task::Context::from_waker(
        core::task::Waker::noop(),
    ));
    if result.is_pending() {
        narf_scheduler::block_on_spin(narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(
            2_000_000,
        )));
    }
    result
}

fn smoke_command_timeout_pokes_pci_config_space() -> TestResult {
    let Ok((mut hardware, mut firmware)) = super::model::create(false) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    {
        let mut operation = core::pin::pin!(hardware.command(1, 0x0d, &[0x5a; 4]));
        if !poll(operation.as_mut()).is_pending() {
            return TestResult::Fail("command wait completed without a response");
        }
        // Drive the wait past Linux's 200 ms HOST_COMPLETE_QUICK_TIMEOUT
        // without injecting a response (each pending poll advances ~2 ms
        // of real time). The poke fires on the first poll after 200 ms.
        let deadline = narf_time::Deadline::after_ms(250);
        while !deadline.expired() {
            if !poll(operation.as_mut()).is_pending() {
                return TestResult::Fail("command wait completed without a response");
            }
        }
        // The poke must not retire the command: a response injected
        // after it still completes the wait.
        firmware.inject(0x0d, 1, 0, &[]);
        if !matches!(poll(operation.as_mut()), core::task::Poll::Ready(Ok(_))) {
            return TestResult::Fail("response after PCI poke did not retire the command");
        }
    }
    if hardware.poke_count() != 1 {
        return TestResult::Fail("command wait did not poke PCI config space exactly once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_command_timeout_pokes_pci_config_space
);

fn smoke_command_timeout_poke_then_fails_transport() -> TestResult {
    let Ok((mut hardware, _firmware)) = super::model::create(false) else {
        return TestResult::Skip("iwlwifi fixture DMA allocation failed");
    };
    {
        let mut operation = core::pin::pin!(hardware.command(1, 0x0d, &[0x5a; 4]));
        // No response is ever injected: drive the wait to its 2000 ms
        // deadline. The poke must have fired exactly once on the way; the
        // timeout forces a firmware NMI (Linux `iwl_trans_pcie_sync_nmi`,
        // up to 250 ms waiting for SW_ERR) and fails the transport, the
        // STATUS_FW_ERROR that fails every later Linux host command.
        let deadline = narf_time::Deadline::after_ms(3000);
        loop {
            if let core::task::Poll::Ready(result) = poll(operation.as_mut()) {
                match result {
                    Err("firmware command timed out") => break,
                    Err(_) => {
                        return TestResult::Fail("unanswered command failed with the wrong error");
                    }
                    Ok(_) => {
                        return TestResult::Fail("unanswered command completed without a response");
                    }
                }
            }
            if deadline.expired() {
                return TestResult::Fail("command wait did not time out");
            }
        }
    }
    if hardware.poke_count() != 1 {
        return TestResult::Fail(
            "timed-out command wait did not poke PCI config space exactly once",
        );
    }
    if !hardware.is_failed() {
        return TestResult::Fail("timed-out command did not fail the transport");
    }
    // The RAM model is Bz: iwl_trans_force_nmi rings CSR_DOORBELL_VECTOR.
    if hardware.mmio.read(regs::CSR_DOORBELL_VECTOR) != regs::DOORBELL_TO_ISR6_NMI_BIT {
        return TestResult::Fail("timed-out command did not force a firmware NMI");
    }
    // STATUS_FW_ERROR: the next host command fails without being sent.
    if !matches!(
        narf_scheduler::block_on_spin(hardware.command(1, 0x0d, &[0x5a; 4])),
        Err("Wi-Fi transport failed")
    ) {
        return TestResult::Fail("transport accepted a command after the timeout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_command_timeout_poke_then_fails_transport
);

/// Linux `iwl_trans_force_nmi` by family, then `iwl_trans_pcie_sync_nmi`'s
/// wait: a latched SW_ERR cause (`MSIX_HW_INT_CAUSES_REG_SW_ERR`, `_BZ` on
/// Bz) ends it at once; without one it waits.
fn smoke_command_timeout_nmi_by_family() -> TestResult {
    use crate::iwlwifi::iwl_msix::CSR_MSIX_HW_INT_CAUSES_AD;
    let families = [
        (rx_rfh::CompletionFormat::Qu, 1u32 << 25),
        (rx_rfh::CompletionFormat::Ax210, 1 << 25),
        (rx_rfh::CompletionFormat::Bz, 1 << 5),
    ];
    for (format, sw_error) in families {
        let Ok((mut hardware, mut firmware)) = super::model::create_for_format(false, format)
        else {
            return TestResult::Skip("iwlwifi fixture DMA allocation failed");
        };
        // Without SW_ERR the wait yields (bounded by 250 ms).
        {
            let mut nmi = core::pin::pin!(hardware.sync_nmi());
            if !poll(nmi.as_mut()).is_pending() {
                return TestResult::Fail("NMI wait ended without a SW_ERR cause");
            }
        }
        firmware.register(CSR_MSIX_HW_INT_CAUSES_AD, sw_error);
        {
            let mut nmi = core::pin::pin!(hardware.sync_nmi());
            if !poll(nmi.as_mut()).is_ready() {
                return TestResult::Fail("NMI wait ignored the firmware SW_ERR cause");
            }
        }
        let rang = match format {
            rx_rfh::CompletionFormat::Qu => {
                hardware.mmio.read(regs::HBUS_TARG_PRPH_WADDR)
                    == (regs::UREG_NIC_SET_NMI_DRIVER & 0x000f_ffff) | (3 << 24)
                    && hardware.mmio.read(regs::HBUS_TARG_PRPH_WDAT)
                        == regs::NIC_SET_NMI_DRIVER_NMI_FROM_DRIVER
            }
            rx_rfh::CompletionFormat::Ax210 => {
                hardware.mmio.read(regs::HBUS_TARG_PRPH_WADDR)
                    == ((regs::UREG_DOORBELL_TO_ISR6 + regs::UMAC_PRPH_OFFSET) & 0x00ff_ffff)
                        | (3 << 24)
                    && hardware.mmio.read(regs::HBUS_TARG_PRPH_WDAT)
                        == regs::DOORBELL_TO_ISR6_NMI_BIT
            }
            rx_rfh::CompletionFormat::Bz => {
                hardware.mmio.read(regs::CSR_DOORBELL_VECTOR) == regs::DOORBELL_TO_ISR6_NMI_BIT
            }
        };
        if !rang {
            return TestResult::Fail("forced NMI used the wrong family register");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/runtime",
    smoke_command_timeout_nmi_by_family
);
