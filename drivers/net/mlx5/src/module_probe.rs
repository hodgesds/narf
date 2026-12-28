// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ConnectX-4/4 Lx/5/5 Ex/6/6 Dx physical functions over the KABI: the
//! [`crate::engine`] bring-up, one polled channel and the budgeted poller.

use crate::{
    engine::{Mlx5, Mlx5Error},
    platform::{ffi, network, BusDevice},
};
use alloc::sync::Arc;

/// PF device ids, as in Linux `mlx5_core_pci_table` (virtual functions are
/// not claimed).
const IDS: [(u16, &[u8]); 6] = [
    (0x1013, b"mlx5-connectx4"),
    (0x1015, b"mlx5-connectx4-lx"),
    (0x1017, b"mlx5-connectx5"),
    (0x1019, b"mlx5-connectx5-ex"),
    (0x101b, b"mlx5-connectx6"),
    (0x101d, b"mlx5-connectx6-dx"),
];

struct Nic(Arc<Mlx5>);
impl network::Nic for Nic {
    fn sleeps(&self) -> bool {
        true
    }
    fn suspend(&self) {
        // An error leaves the controller failed, which the resume reports.
        let _ = self.0.suspend();
    }
    fn resume(&self) -> Result<(), i32> {
        self.0.resume().map_err(|error| {
            use core::fmt::Write;
            let _ = writeln!(
                crate::platform::console::Writer,
                "mlx5: resume failed: {error:?}"
            );
            -5
        })
    }
    fn transmit(&self, frame: &[u8]) -> Result<(), i32> {
        self.0.transmit(frame).map_err(|error| match error {
            Mlx5Error::TxBusy => -11,
            Mlx5Error::FrameTooLarge => -90,
            Mlx5Error::NoDatapath => -19,
            _ => -5,
        })
    }
    fn tx_ring_len(&self) -> Option<u32> {
        // The KABI reserves one sentinel; every counted frame fits the SQ.
        Some(self.0.tx_capacity() + 1)
    }
    fn poll(&self) {
        self.poll_budget();
    }
    fn poll_budget(&self) -> bool {
        let handled = self.0.drain_datapath(64);
        self.0.service();
        handled != 0
    }
    fn drain_rx(&self) -> bool {
        self.0.drain_datapath(1) != 0
    }
    fn link_up(&self) -> bool {
        self.0.link_state().up
    }
    fn link_details(&self) -> (u32, u32) {
        let link = self.0.link_state();
        if link.up {
            (link.speed_mbps.unwrap_or(0), 2)
        } else {
            (0, 0)
        }
    }
    fn failed(&self) -> bool {
        self.0.access_failed()
    }
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    match bring_up(token) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn bring_up(token: u64) -> Result<(), i32> {
    let device = BusDevice::from_token(token)?;
    if device.vendor != 0x15b3 || !IDS.iter().any(|&(id, _)| id == device.device) {
        return Err(-19);
    }
    device.prepare()?;
    // SAFETY: fresh exclusive PF probe; this probe owns all BAR/DMA grants.
    let controller = unsafe { Mlx5::bring_up(&device) }.map_err(|error| {
        use core::fmt::Write;
        let _ = writeln!(
            crate::platform::console::Writer,
            "mlx5: bring-up failed: {error:?}"
        );
        match error {
            Mlx5Error::Unsupported(_) => -95,
            Mlx5Error::CmdTimeout | Mlx5Error::FwInitTimeout => -110,
            Mlx5Error::DmaAlloc => -12,
            _ => -5,
        }
    })?;
    let mac = controller.mac();
    network::publish(device, mac, Arc::new(Nic(controller)))
}

pub fn register() -> i32 {
    for (id, name) in IDS {
        // SAFETY: static match name and callback; kernel owns match lifetime.
        let rc = unsafe {
            ffi::narf_register_pci_driver(
                name.as_ptr(),
                name.len(),
                0x15b3,
                id,
                probe as *const () as usize,
            )
        };
        if rc != 0 {
            return rc;
        }
    }
    0
}
