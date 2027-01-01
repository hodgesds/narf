// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/vmxnet3/. See LICENSES.md.

//! The compiled module datapath against the host KABI model. Expected
//! values come from Linux `vmxnet3_drv.c` / `vmxnet3_defs.h`, not from the
//! driver's own encoders.

use crate::module_test_support as hw;

const ACTIVATE_DEV: u32 = 0xcafe_0000;
const QUIESCE_DEV: u32 = 0xcafe_0001;
const RESET_DEV: u32 = 0xcafe_0002;
const ECR_RQERR: u32 = 1;
const ECR_TQERR: u32 = 2;
const ECR_LINK: u32 = 4;
// BAR handles in the model: PT (BAR0) is 1, VD (BAR1) is 2.
const PT: u64 = 1;
const VD: u64 = 2;

fn write_position(m: &hw::Model, from: usize, bar: u64, off: u64, value: u32) -> usize {
    from + m.vmx_writes[from..]
        .iter()
        .position(|&w| w == (bar, off, value))
        .unwrap_or_else(|| panic!("no write {value:#x} to {bar}:{off:#x} after #{from}"))
}

/// Linux vmxnet3_activate_dev order: DSAL, DSAH, ACTIVATE_DEV, then RXPROD
/// with ring 1's next2fill (size - 1) and RXPROD2 with ring 2's (0). Returns
/// the position of the ACTIVATE_DEV write.
fn assert_activation_order(m: &hw::Model, from: usize) -> usize {
    let shared = m.vmx_shared();
    let dsal = write_position(m, from, VD, 0x10, shared as u32);
    let dsah = write_position(m, dsal, VD, 0x18, (shared >> 32) as u32);
    let activate = write_position(m, dsah, VD, 0x20, ACTIVATE_DEV);
    let rxprod = write_position(m, activate, PT, 0x800, 255);
    let rxprod2 = write_position(m, activate, PT, 0xa00, 0);
    assert!(rxprod > activate && rxprod2 > activate);
    // Ring 1 holds size - 1 armed buffers; the last slot is held back.
    let gens = m.vmx_rx_gens();
    assert!(gens[..255].iter().all(|&gen| gen == 1));
    assert_eq!(gens[255], 0, "held-back slot must not carry INIT_GEN");
    assert_eq!(m.vmx_rx_available(), 255);
    activate
}

fn frame(tag: u16) -> [u8; 60] {
    let mut frame = [0x5au8; 60];
    frame[..6].copy_from_slice(&[0x00, 0x0c, 0x29, 0x12, 0x34, 0x56]);
    frame[14..16].copy_from_slice(&tag.to_le_bytes());
    frame
}

fn inject(tag: u16) {
    assert!(hw::MODEL.lock().unwrap().inject_vmx(&frame(tag), false));
}

#[test]
fn module_datapath_events_reset_and_exit() {
    hw::MODEL.lock().unwrap().setup_vmxnet3();
    assert_eq!(crate::register(), 0);
    assert_eq!(hw::probe(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.vmx_activations, 1);
        assert_activation_order(&m, 0);
        assert!(m.irq, "MSI-X vector drives the poller");
        assert!(m.budgeted);
        assert!(m.retain);
        assert_eq!(m.tx_ring_len, 256);
        assert!(m.carrier);
        // vmxnet3_enable_all_intrs: device gate open; the vector itself
        // stays masked until the poller rearms it.
        assert_eq!(m.vmx_intr_ctrl() & 1, 0);
        assert_eq!(m.reg(PT, 0), 1);
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(PT, 0), 0, "poller rearms IMR 0");
        assert_eq!((m.speed, m.duplex), (10_000, 2));
    }

    // TX: one descriptor per frame, completion reported FIFO.
    assert_eq!(hw::transmit(1, &frame(1)), 0);
    assert_eq!(hw::MODEL.lock().unwrap().sent, [frame(1).to_vec()]);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 1);

    // RX: in order, and every refill keeps exactly one unarmed slot.
    for tag in 0..3 {
        inject(tag);
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx.len(), 3);
        for (i, rx) in m.rx.iter().enumerate() {
            assert_eq!(rx[..], frame(i as u16)[..]);
        }
        assert_eq!(m.vmx_rx_available(), 255);
    }

    // The stack may drain this ring while a frame is being delivered.
    inject(3);
    inject(4);
    hw::MODEL.lock().unwrap().nested_drain = true;
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx.len(), 5);

    // A burst larger than the budget: 64 now, the rest on the repoll, and
    // across the ring wrap.
    for tag in 5..300 {
        if !hw::MODEL.lock().unwrap().inject_vmx(&frame(tag), false) {
            assert_eq!(hw::poll(1), 1, "full budget requests an immediate repoll");
            inject(tag);
        }
    }
    while hw::poll(1) == 1 {}
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx.len(), 300);
        for (i, rx) in m.rx.iter().enumerate() {
            assert_eq!(rx[14..16], (i as u16).to_le_bytes());
        }
        assert_eq!(m.vmx_rx_available(), 255);
    }

    // Errored frames are dropped and their slot is still recycled.
    assert!(hw::MODEL.lock().unwrap().inject_vmx(&frame(999), true));
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx.len(), 300);
        assert_eq!(m.vmx_rx_available(), 255);
    }

    // LINK event: ECR acknowledged, carrier follows GET_LINK.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.vmx_link = 0;
        m.vmx_raise(ECR_LINK);
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(!m.carrier);
        assert_eq!(m.vmx_ecr(), 0);
    }
    assert_eq!(hw::transmit(1, &frame(2)), -100);
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.vmx_link = (10_000 << 16) | 1;
        m.vmx_raise(ECR_LINK);
    }
    assert_eq!(hw::poll(1), 0);
    assert!(hw::MODEL.lock().unwrap().carrier);

    // TQERR: vmxnet3_process_events reads the queue status and the device
    // is reset (quiesce, reset, activate) with the TX queue restarted.
    let before = {
        let mut m = hw::MODEL.lock().unwrap();
        m.auto_tx = false;
        m.vmx_writes.len()
    };
    assert_eq!(hw::transmit(1, &frame(3)), 0);
    hw::MODEL.lock().unwrap().vmx_raise(ECR_TQERR);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.vmx_ecr(), 0);
        assert_eq!(m.vmx_activations, 2);
        let quiesce = write_position(&m, before, VD, 0x20, QUIESCE_DEV);
        let reset = write_position(&m, quiesce, VD, 0x20, RESET_DEV);
        assert!(assert_activation_order(&m, reset) > reset);
        assert_eq!(m.tx_resets, 1);
        assert!(m.tx_running);
        assert!(
            m.tx_pending.is_empty(),
            "in-flight TX discarded by the reset"
        );
        assert_eq!(m.vmx_intr_ctrl() & 1, 0);
        assert_eq!(m.reg(PT, 0), 0);
        assert!(m.carrier);
    }
    // Both directions work after the reset.
    hw::MODEL.lock().unwrap().auto_tx = true;
    assert_eq!(hw::transmit(1, &frame(4)), 0);
    inject(300);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.sent.last().unwrap()[..], frame(4)[..]);
        assert_eq!(m.tx_completed, 2);
        assert_eq!(m.rx.len(), 301);
        assert_eq!(m.rx[300][14..16], 300u16.to_le_bytes());
    }

    // RQERR takes the same path.
    hw::MODEL.lock().unwrap().vmx_raise(ECR_RQERR);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().vmx_activations, 3);
    assert_eq!(hw::MODEL.lock().unwrap().tx_resets, 2);

    // A system sleep: no interrupt during it, then the same activation again
    // with empty rings.
    let before = hw::MODEL.lock().unwrap().vmx_writes.len();
    assert_eq!(hw::suspend(), 0);
    assert_eq!(hw::transmit(1, &frame(5)), -100);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.vmx_intr_ctrl() & 1, 1, "intrCtrl lacks DISABLE_ALL");
        assert!(!m.carrier);
        m.vmx_active = false;
    }
    assert_eq!(hw::resume(), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        let quiesce = write_position(&m, before, VD, 0x20, QUIESCE_DEV);
        let reset = write_position(&m, quiesce, VD, 0x20, RESET_DEV);
        assert_activation_order(&m, reset);
        assert_eq!(m.vmx_activations, 4);
        assert_eq!(m.vmx_intr_ctrl() & 1, 0);
        assert!(m.carrier);
    }
    assert_eq!(hw::transmit(1, &frame(5)), 0);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(
        hw::MODEL.lock().unwrap().sent.last().unwrap()[..],
        frame(5)[..]
    );

    // Module exit: quiesce and reset before releasing the DMA retention;
    // the poller then stops with the interface down.
    let before = hw::MODEL.lock().unwrap().vmx_writes.len();
    crate::module_probe::exit();
    {
        let m = hw::MODEL.lock().unwrap();
        let quiesce = write_position(&m, before, VD, 0x20, QUIESCE_DEV);
        write_position(&m, quiesce, VD, 0x20, RESET_DEV);
        assert!(!m.vmx_active);
        assert!(!m.retain);
    }
    assert_eq!(hw::poll(1), -5);
    assert!(!hw::MODEL.lock().unwrap().carrier);

    // Without MSI-X the budgeted poller runs with interrupts gated off.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.msix_missing = true;
        m.irq = false;
        m.budgeted = false;
    }
    assert_eq!(hw::probe(2), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.vmx_activations, 5);
        assert!(!m.irq && m.budgeted);
        assert_eq!(m.vmx_intr_ctrl() & 1, 1, "intrCtrl keeps DISABLE_ALL");
    }
    inject(301);
    assert_eq!(hw::poll(2), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx.len(), 302);
}
