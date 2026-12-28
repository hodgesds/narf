// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/i40e/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Memory-backed PF/firmware model. Exercises real AQ, HMC, RSS, queue and
//! recovery code without accessing PCI configuration or a host NIC.
use super::*;
use alloc::{boxed::Box, vec::Vec};
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};

static MODEL: IrqSafeSpinLock<usize> = IrqSafeSpinLock::new(0);
static PUMP_REGISTERED: AtomicBool = AtomicBool::new(false);

fn pump() {
    let ptr = MODEL.lock();
    if *ptr != 0 {
        // SAFETY: Fixture publishes stable boxed storage and unpublishes under
        // this lock after hardware teardown. No real device addresses enter it.
        unsafe {
            let firmware = &mut *(*ptr as *mut Firmware);
            if firmware.cpu == narf_lib::percpu::current_cpu() {
                firmware.step();
            }
        }
    }
}

struct Firmware {
    csr: MmioRegion,
    cpu: usize,
    atq: *mut AqDesc,
    buffers: Vec<*mut u8>,
    properties: [u8; 128],
    queues: u16,
    resets: usize,
    stall_reset: bool,
    reject_vsi: bool,
    /// Fail every `mac_address_write` (0x0108) with an AQ error.
    reject_mac_write: bool,
    mac_writes: usize,
    /// NVM word 0x19, the disabled ports of PRTGEN_CNF, whether the NVM is
    /// another PF's, and who owns it now.
    wol_word: u16,
    ports_off: u8,
    nvm_busy: bool,
    nvm_owned: bool,
    unowned_reads: usize,
    key_commands: usize,
    lut_commands: usize,
    mapping_commands: usize,
    /// The addresses with a filter, how many the VSI can have, and its
    /// promiscuous modes.
    filters: Vec<[u8; 6]>,
    filter_space: usize,
    promiscuous: u16,
}
impl Firmware {
    fn step(&mut self) {
        // SAFETY: all pointers refer exclusively to fixture-owned DMA memory.
        // SAFETY: fixture-owned MMIO; offset is bounded by the four queues.
        unsafe {
            if self.csr.read32(REG_PFGEN_CTRL) & PFGEN_CTRL_PFSWR != 0 {
                if self.stall_reset {
                    return;
                }
                self.resets += 1;
                self.csr.write32(REG_PFGEN_CTRL, 0);
                self.csr.write32(REG_PF_ATQLEN, 0);
                self.csr.write32(REG_PF_ATQH, 0);
                self.csr.write32(REG_PF_ATQT, 0);
                self.csr.write32(irq::REG_PFINT_ICR0, 0);
                self.csr.write32(0x00245900, 0);
                self.csr.write32(0x00245980, 0);
                for q in 0..self.queues {
                    self.csr.write32(ring::reg_qtx_ena(q), 0);
                    self.csr.write32(ring::reg_qrx_ena(q), 0);
                    self.csr.write32(irq::reg_pfint_lnklstn(q), 0);
                }
                self.properties.fill(0);
                self.filters.clear();
                self.promiscuous = 0;
                return;
            }
            for q in 0..self.queues {
                for register in [ring::reg_qtx_ena(q), ring::reg_qrx_ena(q)] {
                    let req = self.csr.read32(register) & 1;
                    self.csr.write32(register, req | (req << 2));
                }
            }
            // GLNVM_SRCTL: START reads the word at bits 29:14.
            let srctl = self.csr.read32(0x000B_6110);
            if srctl & (1 << 30) != 0 {
                let word = if (srctl >> 14) & 0x7fff == 0x19 {
                    self.wol_word
                } else {
                    0
                };
                self.csr.write32(0x000B_6114, u32::from(word) << 16);
                self.csr.write32(0x000B_6110, 1 << 31);
            }
            if self.csr.read32(REG_PF_ATQLEN) & AQLEN_ENABLE == 0 {
                return;
            }
            let slot = self.csr.read32(REG_PF_ATQH) as usize;
            if slot == self.csr.read32(REG_PF_ATQT) as usize {
                return;
            }
            let mut d = core::ptr::read_volatile(self.atq.add(slot));
            let buf = core::slice::from_raw_parts_mut(self.buffers[slot], AQ_BUF_BYTES);
            match d.opcode {
                0x0001 => {
                    // i40e_aqc_get_version: le16 fw_major at 8,
                    // api_major at 12, api_minor at 14.
                    d.params[8] = 6;
                    d.params[12] = 1;
                    d.params[14] = 15;
                }
                0x0008 => {
                    // Resource 1 (the NVM), access 1 (read).
                    if d.params[0..4] != [1, 0, 1, 0] {
                        d.retval = 14;
                    } else if self.nvm_busy {
                        // Another PF has it for 1 ms more.
                        d.retval = 12;
                        d.params[4..8].copy_from_slice(&1u32.to_le_bytes());
                        self.nvm_busy = false;
                    } else {
                        self.nvm_owned = true;
                    }
                }
                0x0009 => self.nvm_owned = false,
                0x0701 => {
                    if !self.nvm_owned {
                        self.unowned_reads += 1;
                    }
                    buf[..2].fill(0);
                    // The last command, the flat module, two bytes at 0x32.
                    if d.params[..8] == [1, 0, 2, 0, 0x32, 0, 0, 0] {
                        buf[..2].copy_from_slice(&self.wol_word.to_le_bytes());
                    }
                }
                0xff03 => {
                    let register =
                        u32::from_le_bytes([d.params[4], d.params[5], d.params[6], d.params[7]]);
                    let port = register.wrapping_sub(0x000B_8120) / 4;
                    if port < 4 && self.ports_off & (1 << port) != 0 {
                        d.params[12] = 1;
                    }
                }
                0x0107 => {
                    d.params[0] = MAC_ADDR_LAN_VALID as u8;
                    buf[..24].fill(0);
                    buf[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
                }
                0x0200 => {
                    buf[..32].fill(0);
                    buf[0] = 1;
                    buf[2] = 1;
                    buf[16] = vsi::ELEMENT_TYPE_VSI;
                    buf[18] = 7;
                }
                0x0108 => {
                    self.mac_writes += 1;
                    if self.reject_mac_write {
                        d.retval = 5;
                    }
                }
                0x0212 => {
                    if self.reject_vsi {
                        d.retval = 5;
                    }
                    d.params[0] = 7;
                    d.params[2] = 3;
                    self.properties[96..98].copy_from_slice(&19u16.to_le_bytes());
                    buf[..128].copy_from_slice(&self.properties);
                }
                0x0211 => {
                    if buf[0] & 4 != 0 {
                        self.properties[8..16].copy_from_slice(&buf[8..16]);
                    }
                    if buf[0] & 0x40 != 0 {
                        self.mapping_commands += 1;
                        self.properties[28..78].copy_from_slice(&buf[28..78]);
                    }
                }
                0x000a => {
                    buf[..128].fill(0);
                    for (i, (id, number, width)) in [
                        (0x40u16, 512u32, 3u32),
                        (0x41, 8, 0),
                        (0x42, 8, 0),
                        (0x43, 9, 0),
                    ]
                    .iter()
                    .enumerate()
                    {
                        let off = i * 32;
                        buf[off..off + 2].copy_from_slice(&id.to_le_bytes());
                        buf[off + 4..off + 8].copy_from_slice(&number.to_le_bytes());
                        buf[off + 8..off + 12].copy_from_slice(&width.to_le_bytes());
                    }
                    d.params[4..8].copy_from_slice(&4u32.to_le_bytes());
                    d.datalen = 128;
                }
                0x0250 => {
                    let count = usize::from(u16::from_le_bytes([d.params[0], d.params[1]]));
                    // Every element is written back, whatever `datalen` says.
                    d.datalen = 16;
                    for element in buf[..count * 16].chunks_exact_mut(16) {
                        let mut addr = [0; 6];
                        addr.copy_from_slice(&element[..6]);
                        // PERFECT_MATCH | IGNORE_VLAN, and USE_SHARED_MAC for
                        // a group.
                        let shared = addr[0] & 1 != 0 && addr != vsi::BROADCAST_MAC;
                        let flags = if shared { 0x15 } else { 0x05 };
                        if d.params[2..4] != 0x8007u16.to_le_bytes() || element[8] != flags {
                            d.retval = 14;
                        } else if self.filters.len() < self.filter_space {
                            self.filters.push(addr);
                            element[12] = 1;
                        } else {
                            element[12] = vsi::MACVLAN_MM_ERR_NO_RES;
                            d.retval = 16;
                        }
                    }
                }
                0x0251 => {
                    let count = usize::from(u16::from_le_bytes([d.params[0], d.params[1]]));
                    for element in buf[..count * 16].chunks_exact(16) {
                        match self
                            .filters
                            .iter()
                            .position(|addr| addr[..] == element[..6])
                        {
                            // PERFECT_MATCH | IGNORE_VLAN.
                            Some(at) if element[8] == 0x09 => {
                                self.filters.remove(at);
                            }
                            _ => d.retval = 2,
                        }
                    }
                }
                0x0254 => {
                    let word = |at: usize| u16::from_le_bytes([d.params[at], d.params[at + 1]]);
                    let (flags, valid, seid) = (word(0), word(2), word(4));
                    if seid == 7 {
                        self.promiscuous = (self.promiscuous & !valid) | (flags & valid);
                    } else {
                        d.retval = 14;
                    }
                }
                0x0607 => {
                    d.params[0] = AQ_LSE_IS_ENABLED as u8;
                    d.params[4] = LINK_INFO_LINK_UP | LINK_INFO_MEDIA_AVAILABLE;
                }
                0x0b02 => {
                    self.key_commands += 1;
                    if d.params[0..2] != 0x8003u16.to_le_bytes()
                        || d.datalen != 52
                        || d.flags & AQ_FLAG_RD == 0
                    {
                        d.retval = 14;
                    }
                }
                0x0b03 => {
                    self.lut_commands += 1;
                    if d.params[0..4] != [3, 128, 1, 0]
                        || d.datalen != 512
                        || buf[..512]
                            .iter()
                            .enumerate()
                            .any(|(i, &q)| q != (i % self.queues as usize) as u8)
                    {
                        d.retval = 14;
                    }
                }
                _ => {}
            }
            d.flags |= AQ_FLAG_DD | AQ_FLAG_CMP;
            core::ptr::write_volatile(self.atq.add(slot), d);
            self.csr
                .write32(REG_PF_ATQH, ((slot + 1) % AQ_RING_LEN as usize) as u32);
        }
    }
}

struct Fixture {
    hardware: Option<Hardware>,
    firmware: Box<Firmware>,
    _memory: DmaBuffer,
}
impl Fixture {
    fn new(queues: u16, device_id: u16) -> Self {
        let mut memory = alloc_coherent(rss::CSR_END as usize, DomainId::DRIVER_0).unwrap();
        memory.as_mut_slice().fill(0);
        let csr = MmioRegion {
            phys: memory.phys_addr(),
            virt: memory.as_mut_ptr() as u64,
            len: memory.len() as u64,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        };
        // SAFETY: fixture-owned MMIO backing, no physical NIC operations.
        unsafe {
            csr.write32(REG_GLNVM_ULD, GLNVM_ULD_READY);
            csr.write32(REG_PFLAN_QALLOC, (1 << 31) | (7 << 16));
            csr.write32(hmc::REG_GLHMC_LANQMAX, 8);
            csr.write32(hmc::REG_GLHMC_LANTXOBJSZ, 7);
            csr.write32(hmc::REG_GLHMC_LANRXOBJSZ, 5);
        }
        let buffer = || alloc_coherent(AQ_BUF_BYTES, DomainId::DRIVER_0).unwrap();
        let atq = buffer();
        let arq = buffer();
        let atq_bufs: Vec<_> = (0..AQ_RING_LEN).map(|_| buffer()).collect();
        let arq_bufs: Vec<_> = (0..AQ_RING_LEN).map(|_| buffer()).collect();
        for (i, buffer) in arq_bufs.iter().enumerate() {
            let mut d = AqDesc {
                flags: AQ_FLAG_BUF | AQ_FLAG_LB,
                datalen: AQ_BUF_BYTES as u16,
                ..AqDesc::default()
            };
            set_desc_buf_addr(&mut d, buffer.dma_addr().raw());
            // SAFETY: unpublished, fixture-owned descriptor rings, bounded slot.
            unsafe {
                write_desc(&atq, i, AqDesc::default());
                write_desc(&arq, i, d);
            }
        }
        let mut firmware = Box::new(Firmware {
            csr,
            cpu: narf_lib::percpu::current_cpu(),
            atq: atq.cpu_mut_ptr_at::<AqDesc>(0),
            buffers: atq_bufs
                .iter()
                .map(|buf| buf.cpu_mut_ptr_at::<u8>(0))
                .collect(),
            properties: [0; 128],
            queues,
            resets: 0,
            stall_reset: false,
            reject_vsi: false,
            reject_mac_write: false,
            mac_writes: 0,
            wol_word: 0,
            ports_off: 0,
            nvm_busy: false,
            nvm_owned: false,
            unowned_reads: 0,
            key_commands: 0,
            lut_commands: 0,
            mapping_commands: 0,
            filters: Vec::new(),
            filter_space: usize::MAX,
            promiscuous: 0,
        });
        let hardware = Hardware {
            dma_device: narf_io::DmaDevice::coherent(),
            csr,
            atq: ManuallyDrop::new(atq),
            arq: ManuallyDrop::new(arq),
            atq_bufs: ManuallyDrop::new(atq_bufs),
            arq_bufs: ManuallyDrop::new(arq_bufs),
            atq_next: IrqSafeSpinLock::new(0),
            arq_ntc: IrqSafeSpinLock::new(0),
            atq_busy: AtomicBool::new(false),
            device_id,
            port_num: 0,
            fw: FirmwareVersion::default(),
            mac: [0; 6],
            link_state: AtomicU64::new(0),
            pf_id: 0,
            base_queue: 0,
            vsi_seid: 0,
            vsi: vsi::VsiParams::default(),
            // SAFETY: fixture MMIO reports bounded, supported HMC geometry.
            hmc: ManuallyDrop::new(unsafe {
                hmc::LanHmc::alloc(
                    &narf_io::DmaDevice::coherent(),
                    &csr,
                    0,
                    queues as u32,
                    queues as u32,
                )
                .unwrap()
            }),
            queues: ManuallyDrop::new(
                (0..queues)
                    .map(|q| {
                        IrqSafeSpinLock::new(
                            ring::QueuePair::alloc(narf_io::DmaDevice::coherent(), q).unwrap(),
                        )
                    })
                    .collect(),
            ),
            mtu: IrqSafeSpinLock::new(mtu::STD_MTU),
            synced: IrqSafeSpinLock::new(rx_mode::Synced::default()),
            rss: rss::RssConfig::default(),
            reset_discarded: 0,
            interrupts: Some(interrupts::Interrupts::simulated(csr, queues)),
            suspended: AtomicBool::new(false),
        };
        *MODEL.lock() = &mut *firmware as *mut Firmware as usize;
        if !PUMP_REGISTERED.swap(true, Ordering::AcqRel) {
            narf_scheduler::sleep_pumps::register_nested_only(pump);
        }
        Self {
            hardware: Some(hardware),
            firmware,
            _memory: memory,
        }
    }
    fn edit<R>(&mut self, f: impl FnOnce(&mut Firmware) -> R) -> R {
        let _guard = MODEL.lock();
        f(&mut self.firmware)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.edit(|fw| {
            fw.stall_reset = false;
            fw.reject_vsi = false;
            fw.reject_mac_write = false;
        });
        self.hardware.take();
        *MODEL.lock() = 0;
    }
}

fn smoke_i40e_multiqueue_firmware_rebuild() -> TestResult {
    let mut fixture = Fixture::new(4, I40E_DEV_SFP_XL710);
    let hw = fixture.hardware.as_mut().unwrap();
    if hw.initialize(false).is_err() {
        return TestResult::Fail("model PF initialization failed");
    }
    let csr = hw.csr;
    for q in 0..4 {
        // SAFETY: fixture-owned MMIO; offset is bounded by the four queues.
        unsafe {
            if csr.read32(ring::reg_qrx_ena(q)) != 5
                || csr.read32(ring::reg_qtx_ena(q)) != 5
                || csr.read32(irq::reg_pfint_lnklstn(q)) != q as u32
            {
                return TestResult::Fail("queue mapping/enable chain missing");
            }
        }
    }
    // SAFETY: fixture-owned CSR bank covers the PF RSS registers.
    unsafe {
        if csr.read32(0x00240000) != 0x03020100
            || csr.read32(0x00243f80) != 0x03020100
            || csr.read32(0x00245900) != 1 << 31
            || csr.read32(0x00245980) != (1 << 1) | (1 << 9) | (1 << 11)
        {
            return TestResult::Fail("PF RSS key/table/hash programming wrong");
        }
    }
    let (rx_prod, rx_cons) = channel();
    let (tx_prod, tx_cons) = channel();
    let device = Arc::new(I40eNic::new(
        fixture.hardware.take().unwrap(),
        rx_cons,
        tx_prod,
    ));
    let (lease, _) = device.lease().unwrap();
    let packet = crate::i40e::tests::tcp_packet(false, 10);
    device.transmit(&packet).unwrap();
    let selected = device.rss.tx_queue(&packet, 4);
    if !lease.queues[selected].lock().tx_pending() {
        return TestResult::Fail("flow TX did not select hardware queue");
    }
    lease.irq().fail();
    let mut cx = Context::from_waker(Waker::noop());
    // This unsubmitted IPC frame must survive recovery in the same TX task.
    let mut tx_prod = device.tx_ipc_ring.lock().take().unwrap();
    let buffer = alloc_coherent(packet.len(), DomainId::DRIVER_0).unwrap();
    let mut frame = Frame::new(buffer, packet.len() as u32);
    frame.payload_mut().copy_from_slice(&packet);
    tx_prod.try_send(frame).unwrap();
    let mut tx = pin!(tx_pump(device.clone(), tx_cons));
    assert!(tx.as_mut().poll(&mut cx).is_pending());
    let mut recovery = pin!(recovery_pump(device.clone()));
    assert!(recovery.as_mut().poll(&mut cx).is_pending());
    if device.lease().is_some() || device.link_up() || fixture.edit(|fw| fw.resets) != 0 {
        return TestResult::Fail("recovery did not withdraw publication before waiting for leases");
    }
    drop(lease);
    // Fail one rebuild after successful reset. It must remain unpublished and
    // retry without replacing the registered interface or its IPC endpoints.
    fixture.edit(|fw| fw.reject_vsi = true);
    let failed = narf_scheduler::responsive_spin_until(
        || {
            pump();
            let _ = recovery.as_mut().poll(&mut cx);
            device.recovery_status().failed_attempts == 1
        },
        narf_time::Deadline::after_ms(1000),
    );
    if !failed || device.lease().is_some() || device.dropped_frames().0 != 1 {
        return TestResult::Fail(
            "failed rebuild published hardware or lost abandoned TX accounting",
        );
    }
    fixture.edit(|fw| fw.reject_vsi = false);
    let restored = narf_scheduler::responsive_spin_until(
        || {
            pump();
            let _ = recovery.as_mut().poll(&mut cx);
            device.recovery_status().generation == 1
        },
        narf_time::Deadline::after_ms(1000),
    );
    if !restored
        || !device.link_up()
        || device.queue_count() != 4
        || device.rx_ipc_ring.lock().is_none()
    {
        return TestResult::Fail("retry failed to restore stable interface");
    }
    let (hw, _) = device.lease().unwrap();
    if hw.queues.iter().any(|q| q.lock().tx_pending())
        || hw.vsi.tc0_queue_count() != 4
        || hw.vsi.qs_handle_0 != 19
        || fixture.edit(|fw| fw.mapping_commands) != 2
    {
        return TestResult::Fail("rebuild retained stale ring state or lost VSI queue handles");
    }
    let _ = tx.as_mut().poll(&mut cx);
    if !hw.queues[selected].lock().tx_pending() {
        return TestResult::Fail("IPC TX did not resume after recovery");
    }
    // Keep the compatibility RX producer alive for the duration of the test.
    drop(rx_prod);
    TestResult::Pass
}
kernel_test_in!("drivers/net/i40e", smoke_i40e_multiqueue_firmware_rebuild);

fn smoke_i40e_x722_rss_and_reset_timeout() -> TestResult {
    let mut fixture = Fixture::new(2, I40E_DEV_SFP_X722);
    if fixture
        .hardware
        .as_mut()
        .unwrap()
        .initialize(false)
        .is_err()
    {
        return TestResult::Fail("X722 AQ RSS setup failed");
    }
    if fixture.edit(|fw| (fw.key_commands, fw.lut_commands)) != (1, 1) {
        return TestResult::Fail("X722 omitted key/LUT AQ commands");
    }
    fixture
        .hardware
        .as_ref()
        .unwrap()
        .transmit(&crate::i40e::tests::tcp_packet(false, 8))
        .unwrap();
    // Cancel an in-flight AQ command: its DMA must stay owned until reset.
    {
        let hw = fixture.hardware.as_ref().unwrap();
        let mut command = pin!(hw.refresh_link_async());
        assert!(command
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        if !hw.atq_busy.load(Ordering::Acquire) {
            return TestResult::Fail("AQ future failed to retain transaction ownership");
        }
    }
    if !fixture.hardware.as_ref().unwrap().irq().failed()
        || fixture
            .hardware
            .as_ref()
            .unwrap()
            .atq_busy
            .load(Ordering::Acquire)
    {
        return TestResult::Fail(
            "AQ cancellation failed to poison PF and release transaction gate",
        );
    }
    let ring_phys = fixture.hardware.as_ref().unwrap().queues[0]
        .lock()
        .tx_ring_phys();
    fixture.edit(|fw| fw.stall_reset = true);
    {
        let hw = fixture.hardware.as_mut().unwrap();
        let mut reset = pin!(hw.recover());
        let mut cx = Context::from_waker(Waker::noop());
        let mut result = None;
        let completed = narf_scheduler::responsive_spin_until(
            || {
                pump();
                if let Poll::Ready(value) = reset.as_mut().poll(&mut cx) {
                    result = Some(value);
                    true
                } else {
                    false
                }
            },
            narf_time::Deadline::after_ms(1500),
        );
        if !completed || result != Some(Err(I40eError::PfResetTimeout)) {
            return TestResult::Fail("stuck reset did not time out");
        }
    }
    let hw = fixture.hardware.as_ref().unwrap();
    if hw.reset_discarded != 0
        || hw.queues[0].lock().tx_ring_phys() != ring_phys
        || !hw.queues.iter().any(|q| q.lock().tx_pending())
    {
        return TestResult::Fail("failed reset reclaimed in-flight DMA");
    }
    fixture.edit(|fw| fw.stall_reset = false);
    if narf_scheduler::block_on_spin(fixture.hardware.as_mut().unwrap().recover()).is_err() {
        return TestResult::Fail("reset retry failed");
    }
    if fixture.edit(|fw| (fw.key_commands, fw.lut_commands)) != (2, 2) {
        return TestResult::Fail("recovery lost X722 RSS configuration");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/i40e", smoke_i40e_x722_rss_and_reset_timeout);

fn smoke_i40e_all_queues_deliver_and_rearm() -> TestResult {
    let mut fixture = Fixture::new(4, I40E_DEV_SFP_XL710);
    fixture
        .hardware
        .as_mut()
        .unwrap()
        .initialize(false)
        .unwrap();
    let (rx_prod, rx_cons) = channel();
    let (tx_prod, _tx_cons) = channel();
    let device = Arc::new(I40eNic::new(
        fixture.hardware.take().unwrap(),
        rx_cons,
        tx_prod,
    ));
    let delivery = Arc::new(IrqSafeSpinLock::new(rx_prod));
    let mut consumer = device.rx_ipc_ring.lock().take().unwrap();
    let (hw, _) = device.lease().unwrap();
    let mut workers = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    for q in 0..4 {
        let mut bytes = crate::i40e::tests::tcp_packet(false, 16);
        bytes[54] = q as u8;
        ring::runtime_tests::inject_rx(&hw.queues[q].lock(), &bytes);
        // Exercise the real handler cookie: only this queue's dynamic control
        // may be masked, then its own drain must rearm it.
        narf_interrupts::dispatch::on_irq(hw.irq().queue_vector(q));
        // SAFETY: fixture-owned MMIO; offset is bounded by the four queues.
        unsafe {
            if hw.csr.read32(irq::reg_pfint_dyn_ctln(q as u16)) & 1 != 0 {
                return TestResult::Fail("queue interrupt did not mask its own route");
            }
        }
        let mut worker = Box::pin(queue_pump(device.clone(), q, delivery.clone()));
        assert!(worker.as_mut().poll(&mut cx).is_pending());
        workers.push(worker);
        let frame = consumer.try_recv().unwrap().unwrap();
        if frame.payload() != bytes || !frame.rx_meta().csum_l4 {
            return TestResult::Fail("nonzero hardware queue lost payload or checksum metadata");
        }
        // SAFETY: fixture-owned MMIO; offset is bounded by the four queues.
        unsafe {
            if hw.csr.read32(irq::reg_pfint_dyn_ctln(q as u16)) & 1 == 0 {
                return TestResult::Fail("queue drain failed to rearm interrupt");
            }
        }
    }
    hw.irq().fail();
    for q in 0..4 {
        // SAFETY: fixture-owned MMIO; offset is bounded by the four queues.
        unsafe {
            if hw.csr.read32(irq::reg_pfint_dyn_ctln(q)) & 1 != 0 {
                return TestResult::Fail("fatal PF left another queue armed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/i40e", smoke_i40e_all_queues_deliver_and_rearm);

/// Linux `i40e_suspend` -> `i40e_io_suspend` returns 0 when firmware
/// rejects `i40e_enable_mc_magic_wake`'s `mac_address_write` (that
/// function is `void`: it logs, and a failed first write skips the
/// second). The PF still quiesces and arms PFPM, so the PM core, which
/// resumes only devices whose suspend succeeded, brings it back.
fn smoke_i40e_suspend_survives_magic_wake_rejection() -> TestResult {
    use narf_net::nic::{NicControl, WolInfo};
    use narf_power::device_pm::DevicePmOps;
    let mut fixture = Fixture::new(4, I40E_DEV_SFP_XL710);
    if fixture
        .hardware
        .as_mut()
        .unwrap()
        .initialize(false)
        .is_err()
    {
        return TestResult::Fail("model PF initialization failed");
    }
    let csr = fixture.hardware.as_ref().unwrap().csr;
    let (rx_prod, rx_cons) = channel();
    let (tx_prod, _tx_cons) = channel();
    let device = Arc::new(I40eNic::new(
        fixture.hardware.take().unwrap(),
        rx_cons,
        tx_prod,
    ));
    device.set_wol_board(wol::WolBoard {
        partition_id_one: true,
        nvm_word: 0,
        mc_magic_wake: true,
    });
    // ethtool's request is what the sleep arms.
    let control = super::super::I40eMtuControl {
        nic: device.clone(),
        wake: None,
    };
    let magic = WolInfo {
        supported: wol::WAKE_MAGIC,
        wolopts: wol::WAKE_MAGIC,
        sopass: [0; 6],
    };
    if control.set_wol(magic).is_err() || control.wol() != Ok(magic) {
        return TestResult::Fail("the board record must admit magic-packet WoL");
    }
    fixture.edit(|fw| {
        fw.reject_mac_write = true;
        fw.mac_writes = 0;
    });
    let suspended = DevicePmOps::suspend(&*device);
    let writes = fixture.edit(|fw| fw.mac_writes);
    // SAFETY: fixture-owned CSR bank covers the PFPM words.
    let pfpm = unsafe { (csr.read32(REG_PFPM_APM), csr.read32(REG_PFPM_WUFC)) };
    let gated = device.suspended.load(Ordering::Acquire);
    let resumed = DevicePmOps::resume(&*device);
    drop(rx_prod);
    if suspended.is_err() {
        return TestResult::Fail("a rejected magic-wake write must not fail i40e_suspend");
    }
    if writes != 1 {
        return TestResult::Fail("a failed LAA_WOL write must skip the MC_MAG_EN write");
    }
    if pfpm != wol::suspend_pfpm(true) || !gated {
        return TestResult::Fail("the PF must still quiesce and arm PFPM");
    }
    if resumed.is_err() || device.suspended.load(Ordering::Acquire) {
        return TestResult::Fail("the suspended PF must resume");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/i40e",
    smoke_i40e_suspend_survives_magic_wake_rejection
);

/// `i40e_read_nvm_word` and the partition count decide which PF may wake,
/// through the shadow RAM register of an XL710 and the firmware of an X722.
fn smoke_i40e_wol_board_from_the_nvm() -> TestResult {
    for did in [I40E_DEV_SFP_XL710, I40E_DEV_SFP_X722] {
        let mut fixture = Fixture::new(4, did);
        let hw = fixture.hardware.as_mut().unwrap();
        if hw.initialize(false).is_err() {
            return TestResult::Fail("model PF initialization failed");
        }
        // SAFETY: fixture-owned CSR bank: GLNVM_SRCTL idle.
        unsafe { hw.csr.write32(0x000B_6110, 1 << 31) };
        // Two of the four ports are there, and the NVM turns port 1 off.
        fixture.edit(|fw| {
            fw.ports_off = 0b1100;
            fw.wol_word = 0b10;
            fw.nvm_busy = true;
        });
        for (pf_id, port_num, wakes) in [(0, 0, true), (1, 1, false), (2, 0, false)] {
            let hw = fixture.hardware.as_mut().unwrap();
            hw.pf_id = pf_id;
            let board = hw.wol_board();
            if wol::wol_supported(&board, port_num) != wakes {
                return TestResult::Fail("the wrong PF may wake the system");
            }
            if board.mc_magic_wake != (did == I40E_DEV_SFP_X722) {
                return TestResult::Fail("only an X722 takes the magic-wake commands");
            }
        }
        if fixture.edit(|fw| fw.unowned_reads != 0 || fw.nvm_owned) {
            return TestResult::Fail("the NVM was read without its lock, or kept");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/i40e", smoke_i40e_wol_board_from_the_nvm);

/// Link-sample media fixture (issue #791 / #867). The params array
/// is the same spec-shaped `struct i40e_aqc_get_link_status` frame
/// the decode smoke in `tests.rs` builds (command_flags:le16,
/// phy_type:u8, link_speed:u8, link_info:u8, …): the sample must
/// carry carrier + speed + media state together into `iface`
/// metadata, and the down sample must still carry the cage state —
/// a seated module with no link is not an empty cage. The PHY
/// type rides decoded as well (`phy_type_name`), from #867's
/// sourced `I40E_PHY_TYPE_*` table; an empty cage has no type
/// to name.
fn smoke_i40e_link_sample_media() -> TestResult {
    let mut p = [0u8; 16];
    p[2] = 0x07; // phy_type: SFI in the #867 table
    p[3] = 1 << 3; // I40E_LINK_SPEED_10GB
    p[4] = LINK_INFO_LINK_UP | LINK_INFO_MEDIA_AVAILABLE;
    p[8..10].copy_from_slice(&9728u16.to_le_bytes());
    let up = link_sample(LinkStatus::parse(&p));
    if !up.carrier || up.speed_mbps != Some(10000) {
        return TestResult::Fail("10G up sample lost carrier or speed");
    }
    if up.media_available != Some(true) || up.phy_type != Some(0x07) {
        return TestResult::Fail("up sample dropped media_available or phy_type");
    }
    if up.phy_type_name != Some("SFI") {
        return TestResult::Fail("up sample did not decode phy_type to SFI");
    }
    // Seated module, link down: carrier false, but the cage state
    // and the PHY type still publish.
    let mut seated_down = [0u8; 16];
    seated_down[2] = 0x07;
    seated_down[4] = LINK_INFO_MEDIA_AVAILABLE;
    let down = link_sample(LinkStatus::parse(&seated_down));
    if down.carrier || down.speed_mbps.is_some() {
        return TestResult::Fail("down sample must clear carrier and speed");
    }
    if down.media_available != Some(true) || down.phy_type != Some(0x07) {
        return TestResult::Fail("down sample dropped the seated-module state");
    }
    if down.phy_type_name != Some("SFI") {
        return TestResult::Fail("down sample dropped the decoded phy_type name");
    }
    // Empty cage: PF healthy, link down, no media.
    let mut empty = [0u8; 16];
    empty[4] = 0;
    let cage = link_sample(LinkStatus::parse(&empty));
    if cage.carrier || cage.media_available != Some(false) {
        return TestResult::Fail("empty cage must read down with no media");
    }
    if cage.phy_type_name.is_some() {
        return TestResult::Fail("empty cage must not name a PHY type");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/i40e", smoke_i40e_link_sample_media);

/// An MTU change restarts the rings, as Linux `i40e_change_mtu` →
/// `i40e_vsi_reinit_locked` does (down cleans both rings to slot 0,
/// up writes fresh contexts). Re-enabling the queues puts the device
/// back at descriptor 0 (`QTX_HEAD = 0`, RX context head 0), so the
/// software cursors and descriptors must start there too.
fn smoke_i40e_set_mtu_restarts_rings() -> TestResult {
    let mut fixture = Fixture::new(1, I40E_DEV_SFP_XL710);
    let hw = fixture.hardware.as_mut().unwrap();
    if hw.initialize(false).is_err() {
        return TestResult::Fail("model PF initialization failed");
    }
    // Move both rings off slot 0: one TX submit, one RX completion.
    let frame = crate::i40e::tests::tcp_packet(false, 16);
    if hw.transmit(&frame).is_err() {
        return TestResult::Fail("model PF refused a frame");
    }
    ring::runtime_tests::inject_rx(&hw.queues[0].lock(), &frame);
    if hw.receive().is_none() {
        return TestResult::Fail("model PF lost the injected frame");
    }
    let (posted, _, rx_next, _) = ring::runtime_tests::cursors(&hw.queues[0].lock());
    if posted == 0 || rx_next != 1 {
        return TestResult::Fail("fixture did not move the ring cursors");
    }

    if hw.set_mtu(9000).is_err() {
        return TestResult::Fail("model PF refused MTU 9000");
    }
    let queue = hw.queues[0].lock();
    let (tx_next, tx_clean, rx_next, rx_max) = ring::runtime_tests::cursors(&queue);
    if (tx_next, tx_clean, rx_next) != (0, 0, 0) {
        return TestResult::Fail("MTU change left the ring cursors off the device's slot 0");
    }
    if rx_max != 9022 {
        return TestResult::Fail("MTU change did not move rxmax to MTU + 22");
    }
    let (addr, status, buffer) = ring::runtime_tests::rx_descriptor(&queue, 0);
    if addr != buffer || status != 0 {
        return TestResult::Fail("MTU change did not re-arm the completed RX slot");
    }
    drop(queue);
    // SAFETY: fixture-owned MMIO; queue 0 registers.
    let (tx_tail, rx_tail, tx_ena, rx_ena) = unsafe {
        (
            hw.csr.read32(ring::reg_qtx_tail(0)),
            hw.csr.read32(ring::reg_qrx_tail(0)),
            hw.csr.read32(ring::reg_qtx_ena(0)),
            hw.csr.read32(ring::reg_qrx_ena(0)),
        )
    };
    if tx_tail != 0 || rx_tail != ring::RX_TAIL_INIT as u32 || tx_ena != 5 || rx_ena != 5 {
        return TestResult::Fail("MTU change did not restart the queues from slot 0");
    }
    if *hw.mtu.lock() != 9000 || hw.irq().failed() {
        return TestResult::Fail("MTU change did not complete cleanly");
    }
    // The next frame is posted at slot 0, where the device now is.
    if hw.transmit(&frame).is_err() {
        return TestResult::Fail("model PF refused a frame after the MTU change");
    }
    // SAFETY: fixture-owned MMIO; queue 0 tail register.
    if unsafe { hw.csr.read32(ring::reg_qtx_tail(0)) } != posted as u32 {
        return TestResult::Fail("post-MTU TX did not start at slot 0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/i40e", smoke_i40e_set_mtu_restarts_rings);
/// Drive `recovery` (a `recovery_pump`) and the firmware model until
/// `device` publishes hardware generation `generation`.
fn recover_to<F: Future>(
    device: &I40eNic,
    generation: u64,
    recovery: &mut core::pin::Pin<&mut F>,
    cx: &mut Context<'_>,
) -> bool {
    narf_scheduler::responsive_spin_until(
        || {
            pump();
            let _ = recovery.as_mut().poll(cx);
            device.recovery_status().generation == generation
        },
        narf_time::Deadline::after_ms(1000),
    )
}

/// `i40e_set_rx_mode` and `i40e_sync_vsi_filters`: what the stack wants to
/// receive reaches the firmware, at once or when the Admin Queue is free, and
/// again after a reset. More addresses than there are filters open the VSI
/// (`__I40E_VSI_OVERFLOW_PROMISC`) until fewer than three quarters are left.
fn smoke_i40e_rx_mode_reaches_firmware() -> TestResult {
    use narf_net::iface::{DeviceConfig, DeviceControl, HwAddr};
    const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
    /// The promiscuous modes, and the filters beside those of bring-up.
    fn told(fixture: &mut Fixture) -> (u16, Vec<[u8; 6]>) {
        fixture.edit(|fw| {
            let mut filters = fw.filters.clone();
            filters.retain(|addr| *addr != OWN && *addr != vsi::BROADCAST_MAC);
            filters.sort_unstable();
            (fw.promiscuous, filters)
        })
    }
    const UNICAST: u16 = 0x8001;
    const MULTICAST: u16 = 0x0002;
    const GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0];
    let other = |i: u8| [2, 0, 0, 0, 1, i];
    let mut fixture = Fixture::new(1, I40E_DEV_SFP_XL710);
    let hw = fixture.hardware.as_mut().unwrap();
    if hw.initialize(false).is_err() {
        return TestResult::Fail("model PF initialization failed");
    }
    let (_rx_prod, rx_cons) = channel();
    let (tx_prod, _tx_cons) = channel();
    let device = Arc::new(I40eNic::new(
        fixture.hardware.take().unwrap(),
        rx_cons,
        tx_prod,
    ));
    let control = super::super::I40eMtuControl {
        nic: device.clone(),
        wake: None,
    };
    let set = |promiscuous, all_multicast, addrs: &[[u8; 6]]| {
        let address = |addr: &[u8; 6]| HwAddr {
            addr: *addr,
            unicast: addr[0] & 1 == 0,
            refcount: 1,
        };
        let config = DeviceConfig {
            mac: OWN,
            mtu: 1500,
            promiscuous,
            all_multicast,
            addresses: addrs.iter().map(address).collect(),
        };
        control.configure(&config).is_ok()
    };
    let quiet = if ALWAYS_ALL_MULTICAST { MULTICAST } else { 0 };
    let nine: Vec<[u8; 6]> = (1..=9).map(other).collect();
    for (promiscuous, all_multicast, addrs, want) in [
        (true, false, &nine[..1], UNICAST | MULTICAST),
        (true, true, &nine[..2], UNICAST | MULTICAST),
        (false, true, &[GROUP, other(1)][..], MULTICAST),
        (false, false, &nine[1..3], quiet),
        // The own address is no news, and stays.
        (false, false, &[OWN][..], quiet),
        (false, false, &nine[..0], quiet),
    ] {
        let mut filters = addrs.to_vec();
        filters.retain(|addr| *addr != OWN);
        filters.sort_unstable();
        if !set(promiscuous, all_multicast, addrs) || told(&mut fixture) != (want, filters) {
            return TestResult::Fail("the firmware was not told the receive mode");
        }
    }

    // Another command is on its way: the change is not refused, and the admin
    // pump makes it later.
    let (hw, _) = device.lease().unwrap();
    hw.atq_busy.store(true, Ordering::Release);
    let taken = set(true, false, &[GROUP]);
    let early = told(&mut fixture);
    hw.atq_busy.store(false, Ordering::Release);
    device.sync_rx_mode();
    if !taken
        || early != (quiet, Vec::new())
        || told(&mut fixture) != (UNICAST | MULTICAST, alloc::vec![GROUP])
    {
        return TestResult::Fail("a receive mode set on a busy PF was refused or lost");
    }

    // A reset clears the firmware's filters.
    hw.irq().fail();
    drop(hw);
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut recovery = pin!(recovery_pump(device.clone()));
        if !recover_to(&device, 1, &mut recovery, &mut cx) {
            return TestResult::Fail("the PF was not rebuilt");
        }
    }
    if told(&mut fixture) != (UNICAST | MULTICAST, alloc::vec![GROUP]) {
        return TestResult::Fail("a rebuilt PF lost the receive mode");
    }

    // Room for eight addresses beside the own one and broadcast.
    if !set(false, false, &[]) {
        return TestResult::Fail("the receive mode was refused");
    }
    fixture.edit(|fw| fw.filter_space = 10);
    for (addrs, want, got) in [
        (9, UNICAST | MULTICAST, 8),
        (6, UNICAST | MULTICAST, 6),
        (4, quiet, 4),
    ] {
        let taken = set(false, false, &nine[..addrs]);
        if !taken || told(&mut fixture) != (want, nine[..got].to_vec()) {
            return TestResult::Fail("the VSI does not open when it has too few filters");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/i40e", smoke_i40e_rx_mode_reaches_firmware);

/// A resume whose queue re-enable fails (here: a fatal cause latched
/// in ICR0) must fail the PF into recovery, and the rebuilt
/// generation must come back unsuspended: before the fix the
/// interface gate opened while `Hardware::suspended` stayed set, so
/// the pumps idled forever and TX reported `DeviceFailed`. A
/// generation rebuilt while the interface is still suspended stays
/// gated by the interface until it resumes.
fn smoke_i40e_failed_resume_recovers_unsuspended() -> TestResult {
    let mut fixture = Fixture::new(4, I40E_DEV_SFP_XL710);
    if fixture
        .hardware
        .as_mut()
        .unwrap()
        .initialize(false)
        .is_err()
    {
        return TestResult::Fail("model PF initialization failed");
    }
    let csr = fixture.hardware.as_ref().unwrap().csr;
    let (rx_prod, rx_cons) = channel();
    let (tx_prod, _tx_cons) = channel();
    let device = Arc::new(I40eNic::new(
        fixture.hardware.take().unwrap(),
        rx_cons,
        tx_prod,
    ));
    let mut cx = Context::from_waker(Waker::noop());
    let mut recovery = pin!(recovery_pump(device.clone()));
    let packet = crate::i40e::tests::tcp_packet(false, 10);

    // 1. Suspend, then resume into a fatal cause: resume_plan fails.
    if device.suspend().is_err() {
        return TestResult::Fail("model PF suspend failed");
    }
    // SAFETY: fixture-owned MMIO; ICR0 is in the CSR window.
    unsafe {
        csr.write32(irq::REG_PFINT_ICR0, interrupts::FATAL);
    }
    if device.resume().is_ok() {
        return TestResult::Fail("resume over a fatal cause reported success");
    }
    {
        let (hw, _) = device.lease().unwrap();
        if !hw.irq().failed() {
            return TestResult::Fail("failed resume did not fail the PF into recovery");
        }
    }
    if !recover_to(&device, 1, &mut recovery, &mut cx) {
        return TestResult::Fail("failed resume was not recovered");
    }
    {
        let (hw, _) = device.lease().unwrap();
        if hw.suspended() {
            return TestResult::Fail("recovered generation stayed suspended");
        }
    }
    if device.transmit(&packet).is_err() {
        return TestResult::Fail("TX did not resume after the recovered resume");
    }

    // 2. Rebuild while the interface is suspended: the generation is
    // live, but the interface gate keeps the queue pump idle until
    // resume, which then succeeds.
    if device.suspend().is_err() {
        return TestResult::Fail("model PF second suspend failed");
    }
    device.lease().unwrap().0.irq().fail();
    if !recover_to(&device, 2, &mut recovery, &mut cx) {
        return TestResult::Fail("rebuild during suspend did not complete");
    }
    let delivery = Arc::new(IrqSafeSpinLock::new(rx_prod));
    let mut consumer = device.rx_ipc_ring.lock().take().unwrap();
    let mut worker = Box::pin(queue_pump(device.clone(), 0, delivery));
    {
        let (hw, _) = device.lease().unwrap();
        if hw.suspended() {
            return TestResult::Fail("rebuilt generation kept the suspend gate");
        }
        ring::runtime_tests::inject_rx(&hw.queues[0].lock(), &packet);
    }
    let _ = worker.as_mut().poll(&mut cx);
    if !matches!(consumer.try_recv(), Ok(None)) {
        return TestResult::Fail("queue pump delivered while the interface is suspended");
    }
    if device.resume().is_err() {
        return TestResult::Fail("resume after a rebuild during suspend failed");
    }
    let delivered = narf_scheduler::responsive_spin_until(
        || {
            let _ = worker.as_mut().poll(&mut cx);
            matches!(consumer.try_recv(), Ok(Some(_)))
        },
        narf_time::Deadline::after_ms(1000),
    );
    if !delivered {
        return TestResult::Fail("queue pump did not deliver after resume");
    }

    // 3. D3 reset the PF: the resume succeeds and has it rebuilt.
    // The queue pump goes first, for it may hold a lease of this generation.
    drop(worker);
    if device.suspend().is_err() {
        return TestResult::Fail("model PF third suspend failed");
    }
    // SAFETY: fixture-owned MMIO; the Admin Queue base is in the CSR window.
    unsafe {
        csr.write32(REG_PF_ATQBAL, 0);
    }
    if device.resume().is_err() || !device.lease().unwrap().0.irq().failed() {
        return TestResult::Fail("a PF without its registers was not sent to recovery");
    }
    if !recover_to(&device, 3, &mut recovery, &mut cx) {
        return TestResult::Fail("the PF was not rebuilt after D3");
    }
    if device.transmit(&packet).is_err() {
        return TestResult::Fail("TX did not resume after the rebuild");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/i40e",
    smoke_i40e_failed_resume_recovers_unsuspended
);
