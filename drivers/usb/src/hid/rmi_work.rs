// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Register access of a bound USB RMI4 touchpad, off the report pump
//! (Linux `drivers/hid/hid-rmi.c` and `drivers/input/rmi4/rmi_driver.c`).
//!
//! An attention report may need registers read back, which waits for the
//! device, for as long as it likes to take. Linux takes the report in the
//! URB completion, puts it into `attn_fifo` and lets a threaded interrupt
//! handler wait. NARF's pump does the same: it queues such a report here
//! ([`RmiWork::submit`]) and goes on, and a task of the binding handles the
//! queue with awaited transfers. No spin lock is held while it waits.
//!
//! The answers to a read arrive as input reports. The pump hands them over
//! with [`RmiWork::read_data`] (`rmi_read_data_event`).
//!
//! The reset and system sleep read registers on their own, with the pump
//! away ([`crate::hid::pump_gate`]). They and the worker take turns
//! (`RmiWork::bus`, Linux `page_mutex`).

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_input_driver::hid_rmi::{
    consume_read_chunk, encode_read_addr, encode_set_page, rmi_page, ReadChunk, RMI_READ_RETRIES,
};
use narf_input_driver::rmi4_core::{Rmi4Transport, TransportError};
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock};

use crate::hid::touchpad::{HID_REQ_SET_REPORT, RT_HOST_TO_DEV_CLASS_IFACE};
use crate::xhci::{controller_by_id, Xhci};

/// `attn_fifo` (`DECLARE_KFIFO(attn_fifo, struct rmi4_attn_data, 16)`): a
/// report that finds it full is dropped.
pub const ATTN_FIFO: usize = 16;

/// How long one attempt of a register read waits (`rmi_hid_read_block`).
pub const READ_TIMEOUT_MS: u64 = 1000;

/// How long an interrupt-OUT report may take.
const OUTPUT_TIMEOUT_MS: u64 = 1000;

/// Where the worker sends its reports.
pub(crate) trait RmiPort {
    /// Send an output report (`rmi_write_report`).
    async fn output(&self, report: &[u8]) -> Result<(), TransportError>;
}

/// [`RmiPort`] of a device on an xHCI controller.
#[derive(Copy, Clone, Debug)]
pub struct UsbRmiPort {
    pub controller: u8,
    pub slot_id: u8,
    /// The slot's generation at the bind. The slot may go to another
    /// device while the worker still runs.
    pub generation: u64,
    pub interface: u8,
    /// `None`: output reports go through SET_REPORT.
    pub out_dci: Option<u8>,
}

impl UsbRmiPort {
    fn xhci(&self) -> Result<Arc<Xhci>, TransportError> {
        controller_by_id(self.controller)
            .filter(|c| c.device_generation(self.slot_id) == Some(self.generation))
            .ok_or(TransportError::NotReady)
    }

    /// SET_REPORT (HID 1.11 §7.2.2) of an output report.
    async fn set_report(&self, report: &[u8]) -> Result<(), TransportError> {
        let (&id, rest) = report.split_first().ok_or(TransportError::Short)?;
        // A report without an id goes out without the byte for it
        // (`usbhid_set_raw_report`).
        let body = if id == 0 { rest } else { report };
        self.xhci()?
            .control_out_generation(
                self.slot_id,
                self.generation,
                RT_HOST_TO_DEV_CLASS_IFACE,
                HID_REQ_SET_REPORT,
                (2 << 8) | u16::from(id),
                u16::from(self.interface),
                body,
            )
            .await
            .map(|_| ())
            .map_err(|_| TransportError::Short)
    }
}

impl RmiPort for UsbRmiPort {
    async fn output(&self, report: &[u8]) -> Result<(), TransportError> {
        let Some(dci) = self.out_dci else {
            return self.set_report(report).await;
        };
        let len = report.len() as u32;
        {
            let xhci = self.xhci()?;
            // A completion that an earlier report left is not this one's.
            while let Ok(Some(_)) = xhci.poll_interrupt_out(self.slot_id, dci, len) {}
            xhci.arm_interrupt_out(self.slot_id, dci, report)
                .map_err(|_| TransportError::Short)?;
        }
        // The endpoint has one buffer, so the next report waits for this
        // one.
        let deadline = narf_time::Deadline::after_ms(OUTPUT_TIMEOUT_MS);
        loop {
            match self.xhci()?.poll_interrupt_out(self.slot_id, dci, len) {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {}
                Err(_) => return Err(TransportError::Short),
            }
            if deadline.expired() {
                return Err(TransportError::Timeout);
            }
            narf_time::sleep_ms(1).await;
        }
    }
}

/// The address and the contents of a block of registers.
type Block = (u16, Vec<u8>);

/// The registers the worker has read for the report it is on: address and
/// contents of each block. As a transport they let the decoder read them
/// without waiting.
#[derive(Clone, Debug)]
pub struct Registers(Arc<IrqSafeSpinLock<Vec<Block>>>);

impl Rmi4Transport for Registers {
    fn read_block(&mut self, addr: u16, dst: &mut [u8]) -> Result<(), TransportError> {
        let blocks = self.0.lock();
        let (_, block) = blocks
            .iter()
            .find(|(at, block)| *at == addr && block.len() == dst.len())
            .ok_or(TransportError::Timeout)?;
        dst.copy_from_slice(block);
        Ok(())
    }

    /// The decoder writes no register.
    fn write_block(&mut self, _addr: u16, _src: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::Protocol)
    }
}

/// Reports for the worker. They are put in by the report pump in its domain
/// and dropped by whoever suspends or unbinds the device, so they are shared
/// memory, as [`ReadReports`] and [`Registers`] are.
#[derive(Debug)]
struct Queue {
    reports: VecDeque<Vec<u8>>,
    /// A worker is on the queue.
    running: bool,
    /// The device is gone.
    stopped: bool,
}

#[derive(Debug)]
struct ReadReports {
    /// `RMI_READ_REQUEST_PENDING`.
    pending: bool,
    reports: VecDeque<Vec<u8>>,
}

/// The work of one bound device.
#[derive(Debug)]
pub struct RmiWork {
    output_report_size: usize,
    port: UsbRmiPort,
    queue: IrqSafeSpinLock<Queue>,
    reads: IrqSafeSpinLock<ReadReports>,
    /// `page_mutex`, with the register page the worker has set.
    bus: Mutex<Option<u8>>,
    registers: Registers,
}

impl RmiWork {
    /// The work of the device at `port`.
    pub fn new(output_report_size: usize, port: UsbRmiPort) -> Self {
        Self {
            output_report_size,
            port,
            queue: IrqSafeSpinLock::new(Queue {
                reports: VecDeque::new(),
                running: false,
                stopped: false,
            }),
            reads: IrqSafeSpinLock::new(ReadReports {
                pending: false,
                reports: VecDeque::new(),
            }),
            bus: Mutex::new(None),
            registers: Registers(Arc::new(IrqSafeSpinLock::new(Vec::new()))),
        }
    }

    /// The device.
    pub fn port(&self) -> UsbRmiPort {
        self.port
    }

    /// The registers read for the report in hand.
    pub fn registers(&self) -> Registers {
        self.registers.clone()
    }

    /// Wait for the device's registers. Whoever moves the page by another
    /// way than this worker leaves `None` behind.
    pub(crate) async fn bus(&self) -> MutexGuard<'_, Option<u8>> {
        self.bus.lock().await
    }

    /// Queue `report`. `true` if no worker runs, and the caller has to start
    /// one.
    pub fn submit(&self, report: &[u8]) -> bool {
        let mut q = self.queue.lock();
        if q.stopped {
            return false;
        }
        if q.reports.len() < ATTN_FIFO {
            with_shared_alloc(|| q.reports.push_back(report.to_vec()));
        }
        !core::mem::replace(&mut q.running, true)
    }

    /// Whether a worker is on earlier reports, so that a new one has to
    /// queue behind them.
    pub fn busy(&self) -> bool {
        self.queue.lock().running
    }

    /// The next report for the worker, which ends when there is none.
    pub(crate) fn next(&self) -> Option<Vec<u8>> {
        let mut q = self.queue.lock();
        if q.stopped {
            q.reports.clear();
        }
        let report = q.reports.pop_front();
        q.running = report.is_some();
        report
    }

    /// The pad goes to sleep: what is queued is dropped (`rmi_disable_irq`).
    pub(crate) fn clear(&self) {
        self.queue.lock().reports.clear();
    }

    /// The device was unbound: nothing is queued any more, and a wait ends.
    pub fn stop(&self) {
        self.queue.lock().stopped = true;
    }

    /// Whether the device was unbound.
    pub(crate) fn stopped(&self) -> bool {
        self.queue.lock().stopped
    }

    /// A read-data report arrived (`rmi_read_data_event`). One that no read
    /// waits for is dropped.
    pub fn read_data(&self, report: &[u8]) {
        let mut reads = self.reads.lock();
        if reads.pending && reads.reports.len() < ATTN_FIFO {
            with_shared_alloc(|| reads.reports.push_back(report.to_vec()));
        }
    }

    /// Read the register blocks `reads` (address, length) for the decoder,
    /// with the `bus` in hand. A block that cannot be read is missing
    /// there.
    pub(crate) async fn fetch(
        &self,
        port: &impl RmiPort,
        page: &mut Option<u8>,
        reads: &[(u16, usize)],
    ) {
        let mut blocks = Vec::new();
        for &(addr, len) in reads {
            let mut block = alloc::vec![0u8; len];
            if self.read_block(port, page, addr, &mut block).await.is_ok() {
                blocks.push((addr, block));
            }
        }
        self.store(blocks);
    }

    /// Set the registers for the report in hand.
    pub(crate) fn store(&self, blocks: Vec<(u16, Vec<u8>)>) {
        let blocks = with_shared_alloc(|| blocks.clone());
        *self.registers.0.lock() = blocks;
    }

    /// `rmi_set_page`.
    async fn set_page(
        &self,
        port: &impl RmiPort,
        current: &mut Option<u8>,
        page: u8,
    ) -> Result<(), TransportError> {
        if *current == Some(page) {
            return Ok(());
        }
        port.output(&encode_set_page(page, self.output_report_size)?)
            .await?;
        *current = Some(page);
        Ok(())
    }

    /// `rmi_hid_read_block`.
    async fn read_block(
        &self,
        port: &impl RmiPort,
        page: &mut Option<u8>,
        addr: u16,
        dst: &mut [u8],
    ) -> Result<(), TransportError> {
        self.set_page(port, page, rmi_page(addr)).await?;
        let request = encode_read_addr(addr, dst.len() as u16, self.output_report_size)?;
        let mut result = Err(TransportError::Timeout);
        for _ in 0..RMI_READ_RETRIES {
            // Data of an earlier attempt is not this one's.
            self.expect_reads(true);
            if let Err(e) = port.output(&request).await {
                result = Err(e);
                break;
            }
            result = self.collect(dst).await;
            if matches!(result, Ok(()) | Err(TransportError::NotReady)) {
                break;
            }
        }
        self.expect_reads(false);
        result
    }

    fn expect_reads(&self, pending: bool) {
        let mut reads = self.reads.lock();
        reads.pending = pending;
        reads.reports.clear();
    }

    /// Fill `dst` from the read-data reports of one attempt.
    async fn collect(&self, dst: &mut [u8]) -> Result<(), TransportError> {
        let mut written = 0;
        // As Linux `wait_event_timeout`, anew for each report with data.
        let mut deadline = narf_time::Deadline::after_ms(READ_TIMEOUT_MS);
        loop {
            let report = self.reads.lock().reports.pop_front();
            if let Some(report) = report {
                if let ReadChunk::Advanced(total) = consume_read_chunk(&report, dst, written)? {
                    if total >= dst.len() {
                        return Ok(());
                    }
                    if total > written {
                        written = total;
                        deadline = narf_time::Deadline::after_ms(READ_TIMEOUT_MS);
                        continue;
                    }
                }
            }
            if self.stopped() {
                return Err(TransportError::NotReady);
            }
            if deadline.expired() {
                return Err(TransportError::Timeout);
            }
            narf_time::sleep_ms(1).await;
        }
    }
}
