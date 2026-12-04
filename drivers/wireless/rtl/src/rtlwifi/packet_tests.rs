// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtlwifi/. See LICENSES.md.

//! Device model observes retained DMA after actual descriptor publication.
use super::super::super::{
    channel_power::tests as power, firmware_transport::Error as AccessError, radio,
};
use super::*;
use alloc::{boxed::Box, sync::Arc, vec};
use core::{
    future::Future,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
include!("radio/packet_golden.rs");
include!("radio/station_golden.rs");

#[derive(Clone)]
struct Region {
    address: u64,
    bytes: Arc<IrqSafeSpinLock<Vec<u8>>>,
    live: Arc<AtomicBool>,
}
struct Block {
    region: Region,
    drops: Arc<AtomicUsize>,
}
impl Drop for Block {
    fn drop(&mut self) {
        self.region.live.store(false, Ordering::Release);
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}
// SAFETY: distinct inert synthetic extents, shared solely with this device
// model; no synthetic address is a CPU pointer or exposed to a physical bus.
unsafe impl Memory for Block {
    fn address(&self) -> u64 {
        self.region.address
    }
    fn len(&self) -> usize {
        self.region.bytes.lock().len()
    }
    fn write32(&mut self, offset: usize, value: u32) -> Result<(), Error> {
        self.write_bytes(offset, &value.to_le_bytes())
    }
    fn read32(&self, offset: usize) -> Result<u32, Error> {
        let mut bytes = [0; 4];
        self.read_bytes(offset, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }
    fn write_bytes(&mut self, offset: usize, bytes: &[u8]) -> Result<(), Error> {
        self.region
            .bytes
            .lock()
            .get_mut(offset..offset + bytes.len())
            .ok_or(Error::Memory)?
            .copy_from_slice(bytes);
        Ok(())
    }
    fn read_bytes(&self, offset: usize, bytes: &mut [u8]) -> Result<(), Error> {
        bytes.copy_from_slice(
            self.region
                .bytes
                .lock()
                .get(offset..offset + bytes.len())
                .ok_or(Error::Memory)?,
        );
        Ok(())
    }
    fn sync(&self) {}
}
struct Model {
    regions: Vec<Region>,
    next: u64,
    live: bool,
    master: bool,
    started: bool,
    complete: bool,
    wait: bool,
    kicks: Vec<u16>,
    observed: Vec<Vec<u8>>,
    descriptors: Vec<Vec<u8>>,
    slots: [usize; 7],
    commands: Vec<(u8, Vec<u8>)>,
    reserved: Vec<Vec<u8>>,
    hold_command: Option<u8>,
    hold_beacon: bool,
    peer: Option<Arc<IrqSafeSpinLock<station_tests::Peer>>>,
    rx_next: usize,
    held: Option<(usize, usize, u32)>,
    error: Option<&'static str>,
}
#[derive(Clone)]
struct PacketPort {
    radio: radio::tests::Port,
    model: Arc<IrqSafeSpinLock<Model>>,
    drops: Arc<AtomicUsize>,
}
impl PacketPort {
    fn new() -> Self {
        Self {
            radio: radio::tests::Port::stable(),
            model: Arc::new(IrqSafeSpinLock::new(Model {
                regions: Vec::new(),
                next: 0x10000,
                live: true,
                master: false,
                started: false,
                complete: true,
                wait: false,
                kicks: Vec::new(),
                observed: Vec::new(),
                descriptors: Vec::new(),
                slots: [0; 7],
                commands: Vec::new(),
                reserved: Vec::new(),
                hold_command: None,
                hold_beacon: false,
                peer: None,
                rx_next: 0,
                held: None,
                error: None,
            })),
            drops: Arc::new(AtomicUsize::new(0)),
        }
    }
    fn primary(&self) -> u8 {
        let rf = self.radio.rf(0x18);
        let center = (rf & 255) as u8;
        if rf & 0xc00 == 0x400 {
            match (self.radio.word(0x440) >> 21) & 3 {
                1 => center.saturating_sub(2),
                2 => center.saturating_add(2),
                _ => 0,
            }
        } else {
            center
        }
    }
    fn emit(&self, bytes: &[u8]) -> Result<(), Error> {
        self.emit_native(bytes, 0, 0, None)
    }
    fn emit_native(
        &self,
        bytes: &[u8],
        report: u32,
        extra: u32,
        phy: Option<&[u8]>,
    ) -> Result<(), Error> {
        let slot = {
            let mut model = self.model.lock();
            let slot = model.rx_next;
            model.rx_next = (slot + 1) % 4;
            slot
        };
        let ring = self.region(u64::from(self.radio.word(LINUX_RX_BASE)));
        if word(&ring.bytes.lock(), slot * 32) & OWN == 0 {
            return Err(Error::Descriptor);
        }
        let mut wire = bytes.to_vec();
        wire.extend_from_slice(&[0; 4]);
        let buffer = self.inject(slot, &wire, 1 << 27, report, extra);
        if let Some(phy) = phy {
            // Literal native shift2/driver-info32. No encoder produces the
            // expected PHY fields or the independently injected packet body.
            buffer.bytes.lock()[2..2 + phy.len()].copy_from_slice(phy);
            buffer.bytes.lock()[34..34 + wire.len()].copy_from_slice(&wire);
            let mut descriptor = ring.bytes.lock();
            let status = word(&descriptor, slot * 32);
            put(
                &mut descriptor,
                slot * 32,
                (status & !(15 << 16)) | (4 << 16) | (1 << 26),
            );
        }
        Ok(())
    }
    fn release_held(&self) {
        let (queue, slot, control) = self.model.lock().held.take().unwrap();
        self.tx_word(queue, slot, 0, control & !OWN);
        self.model.lock().slots[queue] = (slot + 1) % 4;
    }
    fn check(&self) -> Result<(), AccessError> {
        if self.model.lock().live {
            Ok(())
        } else {
            Err(AccessError::Access)
        }
    }
    fn allocate(&self, bytes: usize) -> Block {
        let mut model = self.model.lock();
        let address = (model.next + 255) & !255;
        model.next = address + bytes as u64;
        let region = Region {
            address,
            bytes: Arc::new(IrqSafeSpinLock::new(vec![0; bytes])),
            live: Arc::new(AtomicBool::new(true)),
        };
        model.regions.push(region.clone());
        Block {
            region,
            drops: self.drops.clone(),
        }
    }
    fn live_regions(&self) -> Vec<Region> {
        self.model
            .lock()
            .regions
            .iter()
            .filter(|region| region.live.load(Ordering::Acquire))
            .cloned()
            .collect()
    }
    fn region(&self, address: u64) -> Region {
        self.model
            .lock()
            .regions
            .iter()
            .find(|r| r.address == address)
            .unwrap()
            .clone()
    }
    fn descriptor(&self, queue: usize, slot: usize) -> Vec<u8> {
        let base = self.radio.word(LINUX_TX_BASES[queue]);
        let region = self.region(u64::from(base));
        let bytes = region.bytes.lock()[slot * 64..(slot + 1) * 64].to_vec();
        bytes
    }
    fn tx_word(&self, queue: usize, slot: usize, word: usize, value: u32) {
        let region = self.region(u64::from(self.radio.word(LINUX_TX_BASES[queue])));
        region.bytes.lock()[slot * 64 + word * 4..slot * 64 + word * 4 + 4]
            .copy_from_slice(&value.to_le_bytes());
    }
    fn inject(
        &self,
        slot: usize,
        bytes: &[u8],
        status_extra: u32,
        report: u32,
        extra: u32,
    ) -> Region {
        let ring = self.region(u64::from(self.radio.word(LINUX_RX_BASE)));
        let address = word(&ring.bytes.lock(), slot * 32 + 24);
        let buffer = self.region(u64::from(address));
        // Driver-info=16 and shift=2 exercise actual payload offset handling.
        buffer.bytes.lock()[18..18 + bytes.len()].copy_from_slice(bytes);
        let mut descriptor = ring.bytes.lock();
        let eor = if slot == 3 { 1 << 30 } else { 0 };
        put(
            &mut descriptor,
            slot * 32,
            bytes.len() as u32
                | eor
                | (3 << 28)
                | (2 << 16)
                | (2 << 24)
                | status_extra
                | if bytes.first().is_some_and(|f| f & 0x8c == 0x88) {
                    1 << 23
                } else {
                    0
                },
        );
        put(&mut descriptor, slot * 32 + 4, extra);
        put(&mut descriptor, slot * 32 + 8, 0);
        put(&mut descriptor, slot * 32 + 12, report);
        buffer
    }
}
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
#[async_trait::async_trait]
impl Io for PacketPort {
    fn read8(&self, reg: u16) -> Result<u8, AccessError> {
        self.check()?;
        self.radio.read8(reg)
    }
    fn read32(&self, reg: u16) -> Result<u32, AccessError> {
        self.check()?;
        self.radio.read32(reg)
    }
    fn write8(&self, reg: u16, value: u8) -> Result<(), AccessError> {
        self.check()?;
        // HSISR (0x5c) is write-1-clear (`_rtl_pci_hs_interrupt`).
        let old = self.radio.hardware_read8(reg);
        self.radio.write8(reg, value)?;
        if reg == 0x5c {
            self.radio.hardware_byte(reg, old & !value);
        }
        Ok(())
    }
    fn write32(&self, reg: u16, value: u32) -> Result<(), AccessError> {
        self.check()?;
        // HISR/HISRE are write-1-clear (`rtl88ee_interrupt_recognized`).
        let old = self.radio.word(reg);
        self.radio.write32(reg, value)?;
        if reg == 0xb4 || reg == 0xbc {
            self.radio.hardware_word(reg, old & !value);
        }
        let hold_cam = {
            let model = self.model.lock();
            model.wait && model.hold_command.is_none()
        };
        if reg == 0x670 && value == 0xc0000000 && !hold_cam {
            self.radio.hardware_word(reg, 0);
        }
        Ok(())
    }
    fn write_bytes(&self, reg: u16, bytes: &[u8]) -> Result<(), AccessError> {
        self.check()?;
        self.radio.write_bytes(reg, bytes)?;
        if (0x1d0..=0x1dc).contains(&reg) && reg & 3 == 0 && bytes.len() == 4 {
            // Firmware reads the actually published MMIO lanes, never the
            // caller's source buffer. All extension lanes are observed too.
            let command = self.radio.hardware_read8(reg);
            let length = match command {
                0 | 0x20 | 0x84 => 5,
                1 => 1,
                3 => 2,
                _ => return Err(AccessError::Unsupported),
            };
            let slot = (reg - 0x1d0) / 4;
            let mask = 1 << slot;
            self.radio
                .hardware_byte(0x1cc, self.radio.hardware_read8(0x1cc) | mask);
            let mut payload = Vec::new();
            for at in 0..length {
                payload.push(self.radio.hardware_read8(if at < 3 {
                    reg + 1 + at
                } else {
                    0x1f0 + slot * 4 + at - 3
                }));
            }
            let hold = {
                let mut model = self.model.lock();
                model.commands.push((command, payload));
                model.hold_command == Some(command)
            };
            if !hold {
                self.radio
                    .hardware_byte(0x1cc, self.radio.hardware_read8(0x1cc) & !mask);
            }
        }
        Ok(())
    }
    async fn delay_us(&self, micros: u64) {
        if micros != 1 {
            // A held device wait can be cancelled or explicitly released by
            // the fixture. Re-read the latch while polling: pending() would
            // permanently strand the already-entered production continuation
            // even after the fixture clears CAM/HMETFR and releases the wait.
            core::future::poll_fn(|cx| {
                let wait = { self.model.lock().wait };
                if wait {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        }
        self.radio.delay_us(micros).await;
    }
}
impl Port for PacketPort {
    fn publication(&self) -> Result<Publication, Error> {
        let io = self.clone();
        Ok(Publication::model(Arc::new(move || {
            io.authority(true, || Ok(()))
        })))
    }
    type Buffer = Block;
    fn authority<T>(
        &self,
        active: bool,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.check()?;
        if self.model.lock().master != active {
            return Err(Error::State);
        }
        operation()
    }
    fn allocate_packet(&self, bytes: usize) -> Result<Block, Error> {
        self.check()?;
        Ok(self.allocate(bytes))
    }
    fn master(&self, enabled: bool) -> Result<(), Error> {
        self.check()?;
        let mut model = self.model.lock();
        if enabled && model.started {
            return Err(Error::State);
        }
        model.master = enabled;
        model.started |= enabled;
        Ok(())
    }
    fn kick(&self, bit: u16) -> Result<(), Error> {
        self.check()?;
        // Independent Linux queue dispatch, not the driver's vector index.
        let (base, queue) = match bit {
            16 => (LINUX_TX_BASES[0], 0),
            64 => (LINUX_TX_BASES[1], 1),
            1 => (LINUX_TX_BASES[5], 5),
            2 => (LINUX_TX_BASES[4], 4),
            4 => (LINUX_TX_BASES[3], 3),
            8 => (LINUX_TX_BASES[2], 2),
            _ => return Err(Error::Descriptor),
        };
        let (slot, complete) = {
            let mut model = self.model.lock();
            if !model.master {
                return Err(Error::State);
            }
            model.kicks.push(bit);
            (model.slots[queue], model.complete)
        };
        let ring = self.region(u64::from(self.radio.word(base)));
        let descriptor = ring.bytes.lock()[slot * 64..slot * 64 + 64].to_vec();
        let control = word(&descriptor, 0);
        let length = (control & 0xffff) as usize;
        if control & 0x8c000000 != 0x8c000000
            || (control >> 16) & 255 != 32
            || word(&descriptor, 28) & 0xffff != length as u32
            || !matches!(
                ((word(&descriptor, 4) >> 8) & 31, bit),
                (0x12, 64) | (0x10, 16) | (1 | 2, 1) | (0 | 3, 2) | (4 | 5, 4) | (6 | 7, 8)
            )
            || word(&descriptor, 36) != 0
            || word(&descriptor, 40) != ring.address as u32 + (((slot + 1) % 4) * 64) as u32
        {
            return Err(Error::Descriptor);
        }
        let payload = self.region(u64::from(word(&descriptor, 32)));
        let bytes = payload
            .bytes
            .lock()
            .get(..length)
            .ok_or(Error::Descriptor)?
            .to_vec();
        if bit == 16 {
            if length != 768
                || word(&descriptor, 4) >> 16 & 15 != 7
                || word(&descriptor, 12) & (1 << 31) == 0
                || self.radio.read8(0x101)? & 1 == 0
                || self.radio.read8(0x550)? & 24 != 16
                || self.radio.read8(0x422)? & 64 != 0
                || self.radio.read8(0x20a)? & 1 != 0
            {
                return Err(Error::Descriptor);
            }
            let hold = {
                let mut model = self.model.lock();
                model.reserved.push(bytes);
                model.hold_beacon
            };
            if !hold {
                self.radio.hardware_byte(0x20a, 1);
            }
            // The command-beacon OWN bit may stay set even on completed
            // SRAM upload. Ordinary TX retirement must never consume it.
            return Ok(());
        }
        // Data QSEL is the exact QoS TID (non-QoS DATA uses0).
        let tid = if bytes.first() == Some(&0x88) {
            bytes.get(24).map_or(u32::MAX, |&q| u32::from(q))
        } else {
            0
        };
        if bit & 15 != 0 && (word(&descriptor, 4) >> 8) & 31 != tid {
            return Err(Error::Descriptor);
        }
        self.model.lock().observed.push(bytes.clone());
        self.model.lock().descriptors.push(descriptor.clone());
        let peer = { self.model.lock().peer.clone() };
        let mut held = false;
        if let Some(peer) = peer {
            let wide = peer.lock().ht40;
            let result = {
                let mut peer = peer.lock();
                if self.primary() == peer.channel {
                    peer.react(&bytes)
                } else {
                    Ok((Vec::new(), false))
                }
            };
            match result {
                Ok((replies, hold)) => {
                    for reply in replies {
                        if wide && reply.first() == Some(&0x88) {
                            self.emit_native(&reply, (1 << 6) | (1 << 9) | 19, 0, None)?;
                        } else {
                            self.emit(&reply)?;
                        }
                    }
                    held = hold;
                }
                Err(error) => {
                    self.model.lock().error = Some(error);
                    return Err(Error::Packet);
                }
            }
        }
        if held {
            self.model.lock().held = Some((queue, slot, control));
        }
        if complete && !held {
            let mut bytes = ring.bytes.lock();
            put(&mut bytes, slot * 64, control & !OWN);
            self.model.lock().slots[queue] = (slot + 1) % 4;
        }
        Ok(())
    }
}
fn run<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("unexpected packet model wait"),
    }
}
fn owner() -> (Prepared<PacketPort, Block>, PacketPort) {
    let port = PacketPort::new();
    let factory = power::factory();
    let mut owner = Prepared::allocate(port.clone(), 4, |bytes| Ok(port.allocate(bytes))).unwrap();
    run(owner.prepare()).unwrap();
    run(owner.configure_radio(radio::Profile::from_factory(&factory).unwrap())).unwrap();
    let permission = power::calibration(&factory)
        .permission(&power::domain(17), 1)
        .unwrap();
    run(owner.configure_channel(permission)).unwrap();
    owner.configure_mac(&factory).unwrap();
    (owner, port)
}
fn frame(data: bool) -> Vec<u8> {
    let mut bytes = vec![0; 32];
    bytes[..2].copy_from_slice(&(if data { 0x0108u16 } else { 0x00b0 }).to_le_bytes());
    bytes[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    bytes[10..16].copy_from_slice(&power::factory().mac);
    bytes[16..22].copy_from_slice(&[2, 9, 8, 7, 6, 5]);
    bytes[22..24].copy_from_slice(&0x1230u16.to_le_bytes());
    bytes
}

pub(crate) fn smoke_rtl8188ee_native_packets_use_actual_linux_descriptors_and_dma() -> TestResult {
    let (mut owner, port) = self::owner();
    if owner.start_packets().is_err() {
        return TestResult::Fail("native packet admission failed");
    }
    for data in [
        false, true, false, true, false, true, false, true, false, true,
    ] {
        let bytes = frame(data);
        let queue = if data { 4 } else { 1 };
        let slot = owner.packet.next[queue];
        let id = owner.submit(&bytes, 0).unwrap();
        let descriptor = port.descriptor(queue, slot);
        let mut expected = if data { LINUX_DATA } else { LINUX_MANAGEMENT };
        expected[0] &= !OWN;
        expected[8] = word(&descriptor, 32);
        expected[10] = word(&descriptor, 40);
        if (0..12).any(|n| word(&descriptor, n * 4) != expected[n]) {
            return TestResult::Fail("actual DMA descriptor differs from original Linux setters");
        }
        let receipt = owner.poll_delivery().unwrap().unwrap();
        if receipt.id != id || receipt.bytes != bytes {
            return TestResult::Fail("terminal DMA receipt lost exact native payload");
        }
    }
    let correct = {
        let model = port.model.lock();
        model.kicks == LINUX_POLLS && model.observed.len() == 10
    };
    if !correct || port.drops.load(Ordering::SeqCst) != 10 {
        return TestResult::Fail("Linux native queue polling/retirement differs");
    }
    if port.radio.word(0xb0) != 0
        || port.radio.word(0xb8) != 0
        || port.radio.read8(0x680).unwrap() != 0
    {
        return TestResult::Fail("polling fallback enabled IRQ/HW crypto");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_packets_use_actual_linux_descriptors_and_dma
);

pub(crate) fn smoke_rtl8188ee_native_receive_offset_fcs_profiles_and_repost() -> TestResult {
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    let original = frame(false);
    let mut wire = original.clone();
    wire.extend_from_slice(&[1, 2, 3, 4]);
    port.inject(0, &wire, 0, 0, 0);
    let packet = owner.poll_receive().unwrap().unwrap();
    if packet.bytes() != original || packet.channel() != 1 {
        return TestResult::Fail("native RX offset/FCS boundary differs");
    }
    let ring = port.region(u64::from(port.radio.word(LINUX_RX_BASE)));
    if word(&ring.bytes.lock(), 0) != OWN | 9100 {
        return TestResult::Fail("consumed native RX buffer not reposted");
    }
    // Distinct raw descriptor failures, including non-MPDU reports and an
    // encrypted frame whose native descriptor claims hardware decryption.
    for (index, (status, report, extra, protected)) in [
        (1 << 14, 0, 0, false),
        (1 << 15, 0, 0, false),
        (0, 1 << 14, 0, false),
        (0, 1 << 6, 0, false),
        (0, 1 << 9, 0, false),
        (0, 0, 1 << 14, false),
        (0, 0, 1 << 27, false),
        (0, 0, 0, true),
    ]
    .into_iter()
    .enumerate()
    {
        let slot = (index + 1) % 4;
        let mut rejected = wire.clone();
        if protected {
            rejected[1] |= 0x40;
        }
        port.inject(slot, &rejected, status, report, extra);
        if owner.poll_receive().unwrap().is_some() {
            return TestResult::Fail("native receive admitted a rejected descriptor/profile");
        }
    }
    let mut protected = wire;
    protected[1] |= 0x40;
    port.inject(1, &protected, 1 << 27, 0, 0);
    if owner.poll_receive().unwrap().is_none() {
        return TestResult::Fail("unaltered software-CCMP MPDU was lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_receive_offset_fcs_profiles_and_repost
);

pub(crate) fn smoke_rtl8188ee_native_cancel_timeout_and_stop_retain_owners() -> TestResult {
    for cancel in [false, true] {
        let (mut owner, port) = owner();
        owner.start_packets().unwrap();
        port.model.lock().complete = false;
        owner.submit(&frame(false), 0).unwrap();
        if cancel {
            port.model.lock().wait = true;
            let mut future = Box::pin(owner.wait_delivery(2));
            if future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail("cancel fixture did not wait for actual OWN");
            }
            drop(future);
        } else if run(owner.wait_delivery(2)) != Err(Error::PacketTimeout) {
            return TestResult::Fail("absent native completion did not time out");
        }
        if owner.phase() != Phase::Failed || owner.submit(&frame(false), 0) != Err(Error::State) {
            return TestResult::Fail("cancelled/failed native TX reopened admission");
        }
        owner.stop_packets().unwrap();
        if port.model.lock().master
            || port.radio.read8(0x100).unwrap() & 0xcf != 0
            || port.radio.read8(0x301).unwrap() != 255
        {
            return TestResult::Fail("terminal stop retained an independent packet gate");
        }
        if owner.start_packets() != Err(Error::State) {
            return TestResult::Fail("terminal stop reconstructed active DMA");
        }
        drop(owner);
        if port.drops.load(Ordering::SeqCst) != 0 {
            return TestResult::Fail("stop/cancel released possibly prefetched DMA mappings");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_cancel_timeout_and_stop_retain_owners
);

pub(crate) fn smoke_rtl8188ee_native_irq_masks_and_w1c_recognition_match_linux() -> TestResult {
    use super::super::super::irq::{IRQ_MASK0_88E, IRQ_MASK1_88E, SYS_IRQ_MASK_88E};
    let (mut owner, port) = self::owner();
    // A not-yet-running owner may never unmask (polling profile).
    if owner.enable_interrupts() != Err(Error::State) || port.radio.word(0xb0) != 0 {
        return TestResult::Fail("non-running EE owner unmasked HIMR");
    }
    owner.start_packets().unwrap();
    if port.radio.word(0xb0) != 0 || port.radio.word(0xb8) != 0 {
        return TestResult::Fail("polled start unmasked HIMR before vector bind");
    }
    port.radio.hardware_byte(0x1af, 0x5a);
    let before = port.radio.trace().len();
    if owner.enable_interrupts().is_err() || !owner.interrupts_enabled() {
        return TestResult::Fail("running EE owner refused Linux interrupt masks");
    }
    // rtl88ee_enable_interrupt order: HIMR, HIMRE, C2HEVT_CLEAR, HSIMR.
    let writes: Vec<(u8, u16, u32)> = port.radio.trace()[before..]
        .iter()
        .copied()
        .filter(|(width, _, _)| *width != 0)
        .collect();
    if writes
        != [
            (32, 0xb0, IRQ_MASK0_88E),
            (32, 0xb8, IRQ_MASK1_88E),
            (8, 0x1af, 0),
            (32, 0x58, SYS_IRQ_MASK_88E),
        ]
        || IRQ_MASK0_88E != 0x2000_84ff
        || IRQ_MASK1_88E != 0x100
        || SYS_IRQ_MASK_88E != 0xc0
    {
        return TestResult::Fail("EE interrupt enable differs from rtl88ee_enable_interrupt");
    }
    if owner.enable_interrupts() != Err(Error::State) {
        return TestResult::Fail("EE interrupt masks were programmed twice");
    }
    // Pending: ROK|BEDOK|HSISR_IND plus unmasked BIT31; HISRE RXFOVW|BIT0.
    port.radio.hardware_word(0xb4, 0x8000_8011);
    port.radio.hardware_word(0xbc, 0x101);
    // _rtl_pci_hs_interrupt writes back HSISR | sys mask: every pending
    // bit (including unmasked GPIO BIT0) is W1C-cleared.
    port.radio.hardware_byte(0x5c, 0xc1);
    let recognized = owner.recognize_interrupts();
    let Ok(recognized) = recognized else {
        return TestResult::Fail("EE W1C recognition failed");
    };
    if recognized.inta != 0x8011
        || recognized.intb != 0x100
        || port.radio.word(0xb4) != 0x8000_0000
        || port.radio.word(0xbc) != 1
        || port.radio.hardware_read8(0x5c) != 0
        || port.radio.word(0xb0) != IRQ_MASK0_88E
        || port.radio.word(0xb8) != IRQ_MASK1_88E
        || owner.phase() != Phase::Running
    {
        return TestResult::Fail("EE recognition differs from _rtl_pci_interrupt W1C");
    }
    // Ring service still runs after recognition: a TX completes normally.
    let id = owner.submit(&frame(true), 0).unwrap();
    if owner.poll_delivery().ok().flatten().map(|d| d.id) != Some(id) {
        return TestResult::Fail("EE IRQ profile lost polled ring service");
    }
    // Teardown: the vector withdraw masks without leaving Running.
    if owner.disable_interrupts().is_err()
        || owner.interrupts_enabled()
        || port.radio.word(0xb0) != 0
        || port.radio.word(0xb8) != 0
        || owner.recognize_interrupts() != Err(Error::State)
    {
        return TestResult::Fail("EE vector withdraw left HIMR armed");
    }
    owner.enable_interrupts().unwrap();
    owner.stop_packets().unwrap();
    if owner.interrupts_enabled() || port.radio.word(0xb0) != 0 || port.radio.word(0xb8) != 0 {
        return TestResult::Fail("EE stop left interrupt masks armed");
    }
    // Failure: a vanished function (all-ones HISR) is terminal.
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    owner.enable_interrupts().unwrap();
    port.radio.hardware_word(0xb4, u32::MAX);
    if owner.recognize_interrupts().is_ok() || owner.phase() != Phase::Failed {
        return TestResult::Fail("all-ones HISR was accepted as an interrupt");
    }
    owner.stop_packets().unwrap();
    // Failure: a mask readback mismatch is terminal and never claims IRQs.
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    port.radio.ignore(0xb0);
    if owner.enable_interrupts() != Err(Error::Readback) || owner.phase() != Phase::Failed {
        return TestResult::Fail("EE IMR readback mismatch was accepted");
    }
    if port.drops.load(Ordering::SeqCst) != 0 {
        return TestResult::Fail("EE IRQ teardown released retained DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_irq_masks_and_w1c_recognition_match_linux
);

pub(crate) fn smoke_rtl8188ee_native_leisure_power_save_matches_linux_fwlps() -> TestResult {
    let (mut owner, port) = self::owner();
    if run(owner.enter_leisure()) != Err(Error::State) {
        return TestResult::Fail("EE LPS entered before packet service");
    }
    owner.start_packets().unwrap();
    port.radio.hardware_word(0x6c, 1 << 31);
    port.model.lock().commands.clear();
    if run(owner.enter_leisure()).is_err() || !owner.leisure() {
        return TestResult::Fail("running EE owner refused firmware LPS");
    }
    // rtl88e_set_fw_pwrmode_cmd(FW_PS_DTIM_MODE), then RPWM toggle.
    if port.model.lock().commands != [(0x20, vec![1, 0x10, 5, 0, 0])]
        || port.radio.read8(0x361).unwrap() != 0x80
        || owner.phase() != Phase::Running
    {
        return TestResult::Fail("EE LPS enter differs from _rtl88ee_fwlps_enter");
    }
    if run(owner.enter_leisure()) != Err(Error::State) {
        return TestResult::Fail("EE LPS entered twice");
    }
    // TX stays serviceable in non-low-power LPS (RF_OFF_88E = CLOCK_ON).
    let id = owner.submit(&frame(true), 0).unwrap();
    if owner.poll_delivery().ok().flatten().map(|d| d.id) != Some(id) {
        return TestResult::Fail("EE LPS blocked native ring service");
    }
    if run(owner.leave_leisure()).is_err()
        || owner.leisure()
        || port.model.lock().commands.last() != Some(&(0x20, vec![0, 0x10, 5, 0, 0x0c]))
        || port.radio.read8(0x361).unwrap() != 0
    {
        return TestResult::Fail("EE LPS leave differs from _rtl88ee_fwlps_leave");
    }
    if run(owner.leave_leisure()) != Err(Error::State) {
        return TestResult::Fail("EE LPS left while active");
    }
    // Teardown: disconnect wakes the firmware before the join report.
    run(owner.enter_leisure()).unwrap();
    port.model.lock().commands.clear();
    let _ = run(owner.disconnect_station_peer());
    {
        let model = port.model.lock();
        if model.commands.first() != Some(&(0x20, vec![0, 0x10, 5, 0, 0x0c]))
            || model.commands.get(1) != Some(&(1, vec![0]))
        {
            return TestResult::Fail("EE disconnect skipped the LPS leave");
        }
    }
    if owner.leisure() || run(owner.enter_leisure()) != Err(Error::State) {
        return TestResult::Fail("EE LPS survived terminal stop");
    }
    // Failure: a firmware that never consumes SETPWRMODE is terminal.
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    port.radio.hardware_word(0x6c, 1 << 31);
    port.model.lock().hold_command = Some(0x20);
    if run(owner.enter_leisure()) != Err(Error::CommandTimeout)
        || owner.phase() != Phase::Failed
        || owner.leisure()
    {
        return TestResult::Fail("EE stuck SETPWRMODE was accepted as LPS");
    }
    // Failure: radio off refuses LPS without touching the mailbox.
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    port.radio.hardware_word(0x6c, 0);
    port.model.lock().commands.clear();
    if run(owner.enter_leisure()) != Err(Error::RadioOff) || !port.model.lock().commands.is_empty()
    {
        return TestResult::Fail("EE radio-off LPS reached firmware");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_leisure_power_save_matches_linux_fwlps
);

pub(crate) fn smoke_rtl8188ee_native_rebinding_authority_and_terminal_failure() -> TestResult {
    // Recreate the formerly shared 8192EE register publication. A valid
    // allocation is insufficient if the actual EE queue map is rebound.
    let (mut wrong_map, port) = owner();
    for (&reg, memory) in [0x308, 0x310, 0x318, 0x320, 0x328, 0x330, 0x340]
        .iter()
        .zip(&wrong_map.tx)
    {
        port.radio.write32(reg, memory.address() as u32).unwrap();
    }
    port.radio
        .write32(0x338, wrong_map.receive.as_ref().unwrap().address() as u32)
        .unwrap();
    if wrong_map.start_packets() != Err(Error::Readback) || port.model.lock().master {
        return TestResult::Fail("8192EE base aliases admitted RTL8188EE packet DMA");
    }
    for corrupt in [false, true] {
        let (mut owner, port) = owner();
        owner.start_packets().unwrap();
        owner.submit(&frame(false), 0).unwrap();
        if corrupt {
            port.tx_word(1, 0, 8, 0xdead0000);
        } else {
            port.model.lock().live = false;
        }
        if owner.poll_delivery().is_ok() || owner.phase() != Phase::Failed {
            return TestResult::Fail("rebound descriptor/stale authority completed a native owner");
        }
        if !corrupt && owner.stop_packets().is_ok() {
            return TestResult::Fail("revoked PCI authority performed stop I/O");
        }
        drop(owner);
        if port.drops.load(Ordering::SeqCst) != 0 {
            return TestResult::Fail("ambiguous DMA ownership was released");
        }
    }
    let (mut owner, port) = self::owner();
    port.radio.ignore(0x301);
    if owner.start_packets().is_ok() || owner.phase() != Phase::Failed {
        return TestResult::Fail("ignored native DMA opening was reported ready");
    }
    owner.stop_packets().unwrap();
    if port.model.lock().master {
        return TestResult::Fail("readback failure did not park BME on terminal stop");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_rebinding_authority_and_terminal_failure
);

fn control_owner() -> (Prepared<PacketPort, Block>, PacketPort) {
    let (owner, port) = owner();
    port.radio.w1c(0x20a);
    port.radio.hardware_word(0x6c, 1 << 31);
    (owner, port)
}
const PEER: [u8; 6] = [2, 1, 2, 3, 4, 5];
fn join_control(owner: &mut Prepared<PacketPort, Block>) -> Result<(), Error> {
    run(owner.awake_station())?;
    owner.start_packets()?;
    run(owner.prepare_station_peer(PEER, 0xfff, 0x151, 0x420))?;
    run(owner.complete_station_peer(PEER, 42))
}
pub(crate) fn smoke_rtl8188ee_station_native_mailbox_pages_match_original_linux() -> TestResult {
    let (mut owner, port) = control_owner();
    if join_control(&mut owner).is_err() {
        return TestResult::Fail("native EE awake/peer/JOIN continuation failed");
    }
    let ring = port.descriptor(0, 0);
    let mut descriptor = LINUX_RESERVED_DESCRIPTOR;
    descriptor[8] = word(&ring, 32);
    descriptor[10] = word(&ring, 40);
    if (0..12).any(|index| word(&ring, index * 4) != descriptor[index]) {
        return TestResult::Fail("native BCN DMA descriptor differs from original EE C function");
    }
    let exact = {
        let model = port.model.lock();
        model.reserved.len() == 1 && model.reserved[0] == LINUX_RESERVED_BODY
    };
    if !exact
        || owner.packet.reserved.is_none()
        || port.radio.word(0x608) != super::super::super::packet_mac::RCR | 0xc0
        || port.radio.word(0x508) != 0xa41c
        // rtl_op_add_interface station HW_VAR_RETRY_LIMIT (0x30 short/long).
        || port.radio.read8(0x42a).unwrap() != 0x30
        || port.radio.read8(0x42b).unwrap() != 0x30
        || port.radio.read8(0x102).unwrap() & 3 != 2
        || port.radio.word(0x6a8) & 0x3fff != 42
        || port.radio.read8(0x20a).unwrap() & 1 != 0
    {
        return TestResult::Fail(
            "native EE reserved body/legacy timing/retry/media/peer commit mismatch",
        );
    }
    if run(owner.disconnect_station_peer()).is_err() {
        return TestResult::Fail("native EE disconnect command/park failed");
    }
    let writes: Vec<_> = port
        .radio
        .trace()
        .into_iter()
        .filter(|(width, reg, _)| {
            *width == 8 && ((0x1d0..0x1e0).contains(reg) || (0x1f0..0x200).contains(reg))
        })
        .collect();
    if writes != LINUX_MAILBOX || owner.phase() != Phase::Stopped || port.model.lock().master {
        return TestResult::Fail(
            "actual MMIO mailbox byte lanes/order differ from frozen reference data",
        );
    }
    drop(owner);
    if port.drops.load(Ordering::SeqCst) != 0 {
        return TestResult::Fail("JOIN beacon OWN was reclaimed by an ordinary receipt");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/station",
    smoke_rtl8188ee_station_native_mailbox_pages_match_original_linux
);

pub(crate) fn smoke_rtl8188ee_station_native_mailbox_and_beacon_cancel_retain_owner() -> TestResult
{
    for hold in [0x20, 3, 0, 1, 0xff] {
        let (mut owner, port) = control_owner();
        if hold == 0x20 {
            {
                let mut model = port.model.lock();
                model.hold_command = Some(hold);
                model.wait = true;
            }
            let mut future = Box::pin(owner.awake_station());
            if future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail("awake cancellation fixture did not wait");
            }
            drop(future);
        } else {
            run(owner.awake_station()).unwrap();
            owner.start_packets().unwrap();
            run(owner.prepare_station_peer(PEER, 0xfff, 0x151, 0x420)).unwrap();
            {
                let mut model = port.model.lock();
                model.wait = true;
                if hold == 0xff {
                    model.hold_beacon = true;
                } else {
                    model.hold_command = Some(hold);
                }
            }
            let mut future = Box::pin(owner.complete_station_peer(PEER, 42));
            if future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return TestResult::Fail(
                    "JOIN cancellation fixture did not await native hardware status",
                );
            }
            drop(future);
        }
        if owner.phase() != Phase::Failed || owner.start_packets() != Err(Error::State) {
            return TestResult::Fail("cancelled firmware/BCN owner reopened packet admission");
        }
        owner.stop_packets().unwrap();
        drop(owner);
        if port.drops.load(Ordering::SeqCst) != 0 {
            return TestResult::Fail("cancelled firmware/BCN continuation released published DMA");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/station",
    smoke_rtl8188ee_station_native_mailbox_and_beacon_cancel_retain_owner
);

pub(crate) fn smoke_rtl8188ee_station_native_stale_status_timeout_and_radio_off_close() -> TestResult
{
    let (mut owner, port) = control_owner();
    port.radio.hardware_word(0x6c, 0);
    if run(owner.awake_station()) != Err(Error::RadioOff) || port.model.lock().master {
        return TestResult::Fail("hardware radio-off authorized native station start");
    }
    for stale in [false, true] {
        let (mut owner, port) = control_owner();
        run(owner.awake_station()).unwrap();
        owner.start_packets().unwrap();
        run(owner.prepare_station_peer(PEER, 0xfff, 0x151, 0x420)).unwrap();
        if stale {
            port.radio.hardware_byte(0x20a, 1);
            port.radio.ignore(0x20a);
        } else {
            port.model.lock().hold_beacon = true;
        }
        let expected = if stale {
            Error::Readback
        } else {
            Error::CommandTimeout
        };
        if run(owner.complete_station_peer(PEER, 42)) != Err(expected)
            || owner.phase() != Phase::Failed
        {
            return TestResult::Fail("stale/absent beacon-valid became an acknowledged station");
        }
        if stale && !port.model.lock().reserved.is_empty() {
            return TestResult::Fail("stale BCN_VALID was not rejected before publication");
        }
        owner.stop_packets().unwrap();
        drop(owner);
        if port.drops.load(Ordering::SeqCst) != 0 {
            return TestResult::Fail("ambiguous JOIN completion reclaimed native DMA");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/station",
    smoke_rtl8188ee_station_native_stale_status_timeout_and_radio_off_close
);

#[path = "packet_station_tests.rs"]
pub(crate) mod station_tests;

/// `_rtl88ee_poweroff_adapter` idle proof: only a stopped owner whose TX
/// packet buffer is empty and whose RXDMA reports idle may unmap its rings.
pub(crate) fn smoke_rtl8188ee_native_card_disable_quiescence_reclaims_dma() -> TestResult {
    let (mut owner, port) = self::owner();
    if run(owner.quiesce()) != Err(Error::State) {
        return TestResult::Fail("EE quiesced a never-started owner");
    }
    owner.start_packets().unwrap();
    if run(owner.quiesce()) != Err(Error::State) {
        return TestResult::Fail("EE quiesced a running owner");
    }
    port.model.lock().complete = false;
    owner.submit(&frame(true), 0).unwrap();
    owner.stop_packets().unwrap();
    // A packet still in the TX buffer keeps every mapping.
    port.radio.hardware_byte(0x286, 2);
    port.radio.hardware_byte(0x5f9, 1);
    if run(owner.quiesce()) != Err(Error::PacketTimeout) || owner.reclaimable() {
        return TestResult::Fail("EE busy TX packet buffer was accepted as idle");
    }
    // RXDMA not idle keeps every mapping.
    port.radio.hardware_byte(0x5f9, 0);
    port.radio.hardware_byte(0x286, 0);
    if run(owner.quiesce()) != Err(Error::PacketTimeout) || owner.reclaimable() {
        return TestResult::Fail("EE busy RXDMA was accepted as idle");
    }
    // A reopened host DMA gate is not a stopped owner.
    port.radio.hardware_byte(0x286, 2);
    port.radio.hardware_byte(0x301, 0);
    if run(owner.quiesce()) != Err(Error::Readback) {
        return TestResult::Fail("EE quiesced with host TX DMA open");
    }
    port.radio.hardware_byte(0x301, 0xff);
    if run(owner.quiesce()).is_err() || !owner.reclaimable() {
        return TestResult::Fail("EE idle stopped owner was not proven quiescent");
    }
    if run(owner.quiesce()) != Err(Error::State) || owner.start_packets() != Err(Error::State) {
        return TestResult::Fail("EE quiesced owner reopened");
    }
    drop(owner);
    if !port.live_regions().is_empty() {
        return TestResult::Fail("EE proven-idle owner retained DMA mappings");
    }
    // Teardown without proof still retains everything.
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    owner.stop_packets().unwrap();
    drop(owner);
    if port.live_regions().is_empty() || port.drops.load(Ordering::SeqCst) != 0 {
        return TestResult::Fail("EE unproven stop released DMA mappings");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_card_disable_quiescence_reclaims_dma
);

/// Linux `rtl88ee_update_hal_rate_mask` + `rtl88ee_tx_fill_desc`: the RA
/// mask is H2C 0x84, and only DATA after it clears DISDATAFB with the
/// mask's RATE_ID. RX PHY status yields `_rtl88ee_query_rxphystatus` PWDB.
pub(crate) fn smoke_rtl8188ee_native_rate_mask_enables_data_fallback() -> TestResult {
    let (mut owner, port) = self::owner();
    let mask = [0x05, 0xf0, 0x0f, 0x00, 0x80];
    if run(owner.install_rate_mask(mask, None)) != Err(Error::State) {
        return TestResult::Fail("EE RA mask installed before packet service");
    }
    owner.start_packets().unwrap();
    port.radio.hardware_word(0x6c, 1 << 31);
    // Before the mask: DATA keeps USE_RATE|DISDATAFB and RATE_ID 0.
    let slot = owner.packet.next[4];
    owner
        .submit_aggregate(&frame(true), 11, None, true, false)
        .unwrap();
    let before = port.descriptor(4, slot);
    if word(&before, 16) & (1 << 10) == 0 || word(&before, 4) & (15 << 16) != 0 {
        return TestResult::Fail("DATA fallback enabled without a firmware RA mask");
    }
    owner.poll_delivery().unwrap().unwrap();
    port.model.lock().commands.clear();
    let beacon = port.radio.read8(0x550).unwrap();
    if run(owner.install_rate_mask([0xf5, 0x0f, 0x00, 0x40, 0x80], None)).is_err()
        || owner.rate_mask() != Some(4)
        || port.model.lock().commands != [(0x84, vec![0xf5, 0x0f, 0x00, 0x40, 0x80])]
        || port.radio.read8(0x550).unwrap() != beacon | 8
    {
        return TestResult::Fail("EE RA mask differs from H2C_88E_RA_MASK + BCN_CTRL BIT3");
    }
    // DATA: RATE_ID = ratr_index, DISDATAFB clear, USE_RATE kept.
    let slot = owner.packet.next[4];
    owner
        .submit_aggregate(&frame(true), 11, None, true, false)
        .unwrap();
    let data = port.descriptor(4, slot);
    if word(&data, 16) & (1 << 10) != 0
        || word(&data, 16) & (1 << 8) == 0
        || (word(&data, 4) >> 16) & 15 != 4
        || word(&data, 20) & 63 != 11
    {
        return TestResult::Fail("DATA TXD differs from rtl88ee_tx_fill_desc with useramask");
    }
    owner.poll_delivery().unwrap().unwrap();
    // Management and non-adaptive (special) frames keep the forced rate.
    for (data, adaptive) in [(false, true), (true, false)] {
        let queue = if data { 4 } else { 1 };
        let slot = owner.packet.next[queue];
        owner
            .submit_aggregate(&frame(data), 0, None, adaptive, false)
            .unwrap();
        let other = port.descriptor(queue, slot);
        if word(&other, 16) & (1 << 10) == 0 || word(&other, 4) & (15 << 16) != 0 {
            return TestResult::Fail("non-adaptive frame lost DISDATAFB");
        }
        owner.poll_delivery().unwrap().unwrap();
    }
    // RX: OFDM PHY status (pwdb_all 0x8c -> 60) and CCK (BB 0x824 BIT9).
    let mut phy = [0u8; 28];
    phy[4] = 0x8c;
    let mut beacon_frame = frame(false);
    beacon_frame[0] = 0x80;
    port.emit_native(&beacon_frame, 11, 0, Some(&phy)).unwrap();
    if owner.poll_receive().unwrap().and_then(|p| p.pwdb()) != Some(60) {
        return TestResult::Fail("OFDM RX PWDB differs from _rtl88ee_query_rxphystatus");
    }
    phy[5] = (4 << 5) | 7;
    port.radio.hardware_word(0x824, 1 << 9);
    port.emit_native(&beacon_frame, 0, 0, Some(&phy)).unwrap();
    // LNA4 VGA7 high power: -30 -> 70+6 = 76 (no low-power expansion).
    if owner.poll_receive().unwrap().and_then(|p| p.pwdb()) != Some(76) {
        return TestResult::Fail("CCK high-power RX PWDB differs");
    }
    port.radio.hardware_word(0x824, 0);
    port.emit_native(&beacon_frame, 0, 0, Some(&phy)).unwrap();
    // Low power: 76 -> +3 = 79.
    if owner.poll_receive().unwrap().and_then(|p| p.pwdb()) != Some(79) {
        return TestResult::Fail("CCK low-power RX PWDB differs");
    }
    port.emit(&beacon_frame).unwrap();
    if owner.poll_receive().unwrap().map(|p| p.pwdb()) != Some(None) {
        return TestResult::Fail("RX without PHYST reported a PWDB");
    }
    // Teardown: a terminal stop withdraws the mask (fallback off again).
    owner.stop_packets().unwrap();
    if owner.rate_mask().is_some() {
        return TestResult::Fail("RA mask survived terminal stop");
    }
    // Failure: a firmware that never consumes the mask is terminal and
    // never enables fallback; radio off never reaches the mailbox.
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    port.radio.hardware_word(0x6c, 1 << 31);
    port.model.lock().hold_command = Some(0x84);
    if run(owner.install_rate_mask(mask, None)) != Err(Error::CommandTimeout)
        || owner.phase() != Phase::Failed
        || owner.rate_mask().is_some()
    {
        return TestResult::Fail("stuck RA mask H2C was accepted");
    }
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    port.radio.hardware_word(0x6c, 0);
    port.model.lock().commands.clear();
    if run(owner.install_rate_mask(mask, None)) != Err(Error::RadioOff)
        || !port.model.lock().commands.is_empty()
    {
        return TestResult::Fail("radio-off RA mask reached firmware");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_rate_mask_enables_data_fallback
);

/// Linux `rtl_op_bss_info_changed(!assoc)` on a live owner: JOINBSSRPT
/// disconnect and NO_LINK MAC state with DMA still running; a device-owned
/// frame keeps the terminal path; a stuck mailbox is terminal.
pub(crate) fn smoke_rtl8188ee_native_leave_peer_keeps_dma_for_rejoin() -> TestResult {
    let (mut owner, port) = self::owner();
    if run(owner.leave_station_peer()) != Err(Error::State) || owner.rejoinable() {
        return TestResult::Fail("EE left a peer before packet service");
    }
    owner.start_packets().unwrap();
    port.radio.hardware_word(0x6c, 1 << 31);
    run(owner.install_rate_mask([0x05, 0xf0, 0x0f, 0x00, 0x80], None)).unwrap();
    for (index, byte) in [2u8, 9, 8, 7, 6, 5].into_iter().enumerate() {
        port.radio.write8(0x618 + index as u16, byte).unwrap();
    }
    port.model.lock().commands.clear();
    if !owner.rejoinable()
        || run(owner.leave_station_peer()).is_err()
        || port.model.lock().commands != [(1, vec![0])]
        || owner.phase() != Phase::Running
        || !port.model.lock().master
        || owner.rate_mask().is_some()
        || (0x618..0x61e).any(|reg| port.radio.read8(reg).unwrap() != 0)
        || port.radio.read8(0x102).unwrap() & 3 != 0
    {
        return TestResult::Fail("EE leave differs from JOINBSSRPT + NO_LINK on a live owner");
    }
    // Ring service continues after leaving the peer.
    let id = owner.submit(&frame(false), 0).unwrap();
    if owner.poll_delivery().ok().flatten().map(|d| d.id) != Some(id) {
        return TestResult::Fail("EE leave stopped native ring service");
    }
    // A frame without its host receipt keeps the terminal path.
    port.model.lock().complete = false;
    owner.submit(&frame(false), 0).unwrap();
    if owner.rejoinable() || run(owner.leave_station_peer()) != Err(Error::State) {
        return TestResult::Fail("EE left a peer with a device-owned frame");
    }
    // Failure: a firmware that never consumes JOINBSSRPT is terminal.
    let (mut owner, port) = self::owner();
    owner.start_packets().unwrap();
    port.radio.hardware_word(0x6c, 1 << 31);
    port.model.lock().hold_command = Some(1);
    if run(owner.leave_station_peer()) != Err(Error::CommandTimeout)
        || owner.phase() != Phase::Failed
        || owner.rejoinable()
    {
        return TestResult::Fail("EE stuck JOINBSSRPT left a live owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtlwifi/packet",
    smoke_rtl8188ee_native_leave_peer_keeps_dma_for_rejoin
);
