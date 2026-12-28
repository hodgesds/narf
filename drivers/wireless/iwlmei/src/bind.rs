// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! iwlmei on the MEI client bus (x86_64): `iwl_mei_cl_driver`'s probe and
//! remove (`iwl_mei_probe`, `iwl_mei_alloc_shared_mem`, `iwl_mei_enable`,
//! `iwl_mei_remove`) and the receive path Linux runs from the MEI bus's rx
//! work (`mei_cldev_register_rx_cb(cldev, iwl_mei_rx)` plus the
//! `csa_throttle_end_wk` / `ownership_dwork` / `send_csa_msg_wk` work
//! items), here one task per bind.
//!
//! The task waits on the HECI interrupt ([`MeiDevice::wait_event`]) or on
//! iwlmei's own work bit, and with no MSI vector routed falls back to
//! `mei_me_polling_thread`'s cadence (100 ms after activity, growing to
//! 500 ms idle).
//!
//! [`MeiDevice::wait_event`]: narf_drivers_platform::mei::MeiDevice::wait_event

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Poll};

use narf_drivers_platform::mei::{
    self, MeClientInfo, MeiClHandle, MeiDmaBuffer, MeiUuid, MEI_POLLING_TIMEOUT_ACTIVE_MS,
    MEI_POLLING_TIMEOUT_IDLE_MS,
};
use narf_drivers_platform::mei_bus::{self, MeiClDriver, MeiDev};
use narf_lib::sync::IrqSafeSpinLock;

use crate::client::{SapTransport, EV_WORK};
use crate::sap;
use crate::shmem::SharedArea;
use crate::SAP;

/// `MEI_WLAN_UUID`: the CSME WLAN client.
pub const MEI_WLAN_UUID: MeiUuid = mei::uuid_le(
    0x1328_0904,
    0x7792,
    0x4fcb,
    [0xa1, 0xaa, 0x5e, 0x70, 0xcb, 0xb1, 0xe8, 0x65],
);

/// `ALLOC_SHARED_MEM_RETRY_MAX_NUM`, 100 ms apart: CSME may still be
/// booting its WLAN client (typically after resume).
const ALLOC_SHARED_MEM_RETRY_MAX_NUM: u32 = 3;
const ALLOC_RETRY_MS: u64 = 100;

/// `iwl_mei_cl_driver`.
pub static DRIVER: MeiClDriver = MeiClDriver {
    name: "iwlmei",
    uuid: MEI_WLAN_UUID,
    probe,
    remove,
};

/// The connected client and its shared area.
struct Transport {
    dev: Arc<MeiDev>,
    handle: MeiClHandle,
    area: Arc<MeiDmaBuffer>,
}

impl SapTransport for Transport {
    fn send(&self, msg: &[u8]) -> Result<usize, i32> {
        self.dev.cl_send(self.handle, msg)
    }

    fn area(&self) -> &dyn SharedArea {
        &*self.area
    }
}

/// The bind `remove` undoes: (device, host client, SAP generation).
static BOUND: IrqSafeSpinLock<Option<(Arc<MeiDev>, MeiClHandle, u64)>> = IrqSafeSpinLock::new(None);

/// `module_mei_cl_driver(iwl_mei_cl_driver)`.
pub fn register() {
    mei_bus::register_driver(&DRIVER);
}

/// `iwl_mei_alloc_shared_mem`: SAP v4's area first; a CSME running v3
/// reserved less memory for the host and refuses it, so v3's follows.
fn alloc_shared_mem(dev: &MeiDev, handle: MeiClHandle) -> Result<(Arc<MeiDmaBuffer>, u8), i32> {
    let v4 = sap::shared_mem_size(sap::SAP_VERSION_4);
    match dev.cl_dma_map(handle, sap::HBM_DMA_BUF_ID_WLAN, v4) {
        Ok(area) => Ok((area, sap::SAP_VERSION_4)),
        Err(_) => {
            let v3 = sap::shared_mem_size(sap::SAP_VERSION_3);
            dev.cl_dma_map(handle, sap::HBM_DMA_BUF_ID_WLAN, v3)
                .map(|area| (area, sap::SAP_VERSION_3))
        }
    }
}

/// `iwl_mei_probe`.
fn probe(dev: &Arc<MeiDev>, client: MeClientInfo) -> Result<(), i32> {
    let handle = dev.cl_link(client.addr)?;
    let mut mapped = Err(mei::errno::ENOMEM);
    for attempt in 0..ALLOC_SHARED_MEM_RETRY_MAX_NUM {
        mapped = alloc_shared_mem(dev, handle);
        if mapped.is_ok() {
            break;
        }
        if attempt + 1 < ALLOC_SHARED_MEM_RETRY_MAX_NUM {
            // msleep(100) in a probe context that may block.
            narf_scheduler::responsive_spin_until(
                || false,
                narf_time::Deadline::after_ms(ALLOC_RETRY_MS),
            );
        }
    }
    let (area, version) = match mapped {
        Ok(m) => m,
        Err(e) => {
            let _ = dev.cl_disconnect(handle);
            return Err(e);
        }
    };
    // iwl_mei_enable: mei_cldev_enable on the mapped host client.
    if let Err(e) = dev.cl_connect_linked(handle) {
        let _ = dev.cl_dma_unmap(handle);
        return Err(e);
    }
    let transport = Arc::new(Transport {
        dev: dev.clone(),
        handle,
        area,
    });
    let generation = match SAP.attach(transport, version) {
        Ok(g) => g,
        Err(e) => {
            let _ = dev.cl_disconnect(handle);
            let _ = dev.cl_dma_unmap(handle);
            return Err(e);
        }
    };
    *BOUND.lock() = Some((dev.clone(), handle, generation));
    narf_scheduler::spawn(rx_task(dev.clone(), handle, generation));
    Ok(())
}

/// `iwl_mei_remove`: the SAP half ([`crate::client::Sap::detach`]), then
/// `mei_cldev_disable` and `iwl_mei_free_shared_mem`.
fn remove() {
    let Some((dev, handle, _)) = BOUND.lock().take() else {
        return;
    };
    SAP.detach(dev.cl_connected(handle));
    let _ = dev.cl_disconnect(handle);
    let _ = dev.cl_dma_unmap(handle);
}

static NEXT_WAITER: AtomicU64 = AtomicU64::new(1);

/// Wait for the HECI interrupt, iwlmei's work bit, or `timeout_ms`.
async fn wait_either(dev: &MeiDev, timeout_ms: u64) {
    let id = NEXT_WAITER.fetch_add(1, Ordering::Relaxed);
    let mut irq = core::pin::pin!(dev.wait_event(timeout_ms));
    core::future::poll_fn(|cx: &mut Context<'_>| {
        if SAP.events().arm(id, EV_WORK, cx.waker()).is_ready() {
            return Poll::Ready(());
        }
        if core::future::Future::poll(irq.as_mut(), cx).is_ready() {
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await;
    SAP.events().disarm(id);
    SAP.events().set(0, EV_WORK);
}

/// The receive path of one bind: `iwl_mei_rx` for every message the WLAN
/// client sends, then the delayed work that is due. Ends with the bind.
async fn rx_task(dev: Arc<MeiDev>, handle: MeiClHandle, generation: u64) {
    let mut buf = [0u8; sap::ME_RX_BUF_LEN];
    let mut poll_ms = MEI_POLLING_TIMEOUT_ACTIVE_MS;
    while SAP.is_attached(generation) {
        let mut active = false;
        loop {
            match dev.cl_recv_nonblock(handle, &mut buf) {
                // "got an empty response".
                Ok(0) => active = true,
                Ok(n) => {
                    active = true;
                    SAP.handle_me_msg_of(generation, &buf[..n]);
                }
                // -EAGAIN: nothing more; anything else is a link or
                // connection loss the bus answers with a remove.
                Err(_) => break,
            }
        }
        let now = narf_time::cycles_to_ns(narf_time::now_cycles());
        let next = SAP.run_deferred(now);
        // mei_me_polling_thread's cadence.
        poll_ms = if active {
            MEI_POLLING_TIMEOUT_ACTIVE_MS
        } else {
            (poll_ms + MEI_POLLING_TIMEOUT_ACTIVE_MS).min(MEI_POLLING_TIMEOUT_IDLE_MS)
        };
        let mut timeout = if dev.interrupts_enabled() {
            MEI_POLLING_TIMEOUT_IDLE_MS
        } else {
            poll_ms
        };
        if let Some(t) = next {
            timeout = timeout.min((t.saturating_sub(now) / 1_000_000).max(1));
        }
        wait_either(&dev, timeout).await;
    }
}
