// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Wave-3 lane pmwake fixtures (`drivers/net/aqc113`): the descriptor
//! rings allocated against the PCI function's DMA device
//! (`dma_alloc_coherent(aq_nic_get_dev(aq_nic), ..)` in `aq_ring_alloc` /
//! `aq_ring_hwts_rx_alloc`).

#![cfg(target_arch = "x86_64")]

use narf_io::{dma_bit_mask, DmaCoherence, DmaDevice};
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::hw::AqNicCfg;
use crate::pci::HW_ATL2_CAPS_AQC113;
use crate::ring::{aq_ring_hwts_rx_alloc_on, AqRing};

fn smoke_aqc_w3_pmwake_rings_use_the_function_dma_device() -> TestResult {
    let mut cfg = AqNicCfg::new(&HW_ATL2_CAPS_AQC113);
    cfg.txds = 512;
    cfg.rxds = 512;
    // A function limited to 32-bit coherent DMA: every descriptor byte
    // must lie below 4 GiB (dma_alloc_coherent honours
    // coherent_dma_mask).
    let mut dev = DmaDevice::coherent();
    if dev.dma_set_coherent_mask(dma_bit_mask(32)).is_err() {
        return TestResult::Fail("a 32-bit coherent mask must be supported");
    }
    cfg.dma = Some(dev.clone());
    let txd = u64::from(cfg.aq_hw_caps.txd_size);
    let Ok(mut tx) = AqRing::tx_alloc(0, &cfg) else {
        return TestResult::Fail("aq_ring_tx_alloc failed under a 32-bit mask");
    };
    let tx_end = tx.dx_ring_pa + 512 * txd - 1;
    tx.free();
    if tx_end > 0xffff_ffff {
        return TestResult::Fail("the TX descriptor ring ignored the coherent DMA mask");
    }
    let rxd = u32::from(cfg.aq_hw_caps.rxd_size);
    let Ok(mut hwts) = aq_ring_hwts_rx_alloc_on(&dev, 1, 512, rxd) else {
        return TestResult::Fail("aq_ring_hwts_rx_alloc failed under a 32-bit mask");
    };
    let hwts_end = hwts.dx_ring_pa + 512 * u64::from(rxd) - 1;
    hwts.free();
    if hwts_end > 0xffff_ffff {
        return TestResult::Fail("the HWTS ring ignored the coherent DMA mask");
    }
    // A non-coherent function with no Devicetree pool has no coherent
    // backing (NARF cannot remap System RAM uncached): the allocation
    // fails, -ENOMEM from aq_ring_alloc.
    cfg.dma = Some(DmaDevice::new(DmaCoherence::NonCoherent, None, None));
    if AqRing::tx_alloc(0, &cfg).is_ok() {
        return TestResult::Fail("a non-coherent device without a pool must not get a ring");
    }
    // A fixture NIC (no function): the plain coherent allocation.
    cfg.dma = None;
    match AqRing::tx_alloc(0, &cfg) {
        Ok(mut r) => r.free(),
        Err(_) => return TestResult::Fail("a fixture NIC must still allocate its rings"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w3_pmwake_rings_use_the_function_dma_device
);
