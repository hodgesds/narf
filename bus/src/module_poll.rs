// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Task-context IRQ polling and synchronous packet drains for module NICs.
use super::*;

/// Register a 32-bit interrupt-mask register to clear in the kernel hard
/// handler. No module code or waiting is permitted in the hard IRQ path.
pub fn module_irq_mask_on_entry(owner: u64, token: u64, vector: u16, bar: u64, offset: u64) -> i32 {
    if bar == 0 || offset & 3 != 0 {
        return -22;
    }
    let mut contexts = DEVICE_CTXS.lock();
    let Some(ctx) = contexts
        .iter_mut()
        .find(|c| c.owner == owner && c.token == token)
    else {
        return -19;
    };
    if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
        return -19;
    }
    let Some(region) = ctx.bars.get(bar as usize - 1) else {
        return -22;
    };
    if offset.checked_add(4).is_none_or(|end| end > region.len) {
        return -22;
    }
    let Some(irq) = ctx.irqs.iter_mut().find(|i| u16::from(i.vector) == vector) else {
        return -22;
    };
    irq.mask = Some((bar, offset));
    0
}

/// Budgeted poller woken by this device's claimed IRQ. The 100-ms fallback
/// drives watchdog/PHY work and recovers missed interrupts. One poll owner.
pub fn module_spawn_irq_poller(
    owner: u64,
    token: u64,
    vector: u16,
    callback: ModuleCallbackFn,
    cookie: u64,
) -> i32 {
    let Ok(vector) = u8::try_from(vector) else {
        return -22;
    };
    spawn_poller(owner, token, callback, cookie, true, Some(vector))
}

/// Register a nonblocking packet-only callback for synchronous network waits.
/// It must never initialize firmware, reset hardware or wait on registers.
pub fn module_netif_set_rx_drain(
    owner: u64,
    token: u64,
    ifindex: u32,
    callback: ModuleCallbackFn,
) -> i32 {
    {
        let mut contexts = DEVICE_CTXS.lock();
        let Some(ctx) = contexts
            .iter_mut()
            .find(|c| c.owner == owner && c.token == token)
        else {
            return -19;
        };
        if ctx.cap.invoke(DeviceOp(|| ())).is_err() {
            return -19;
        }
        let Some(iface) = ctx.net_iface.as_mut().filter(|i| i.ifindex == ifindex) else {
            return -22;
        };
        iface.rx_drain = Some(callback);
    }
    narf_net::iface::install_rx_drain(drain);
    0
}
fn drain() -> bool {
    let callbacks: Vec<_> = DEVICE_CTXS
        .lock()
        .iter()
        .filter_map(|ctx| {
            let callback = ctx.net_iface.as_ref()?.rx_drain?;
            Some((ctx.owner, ctx.token, ctx.cap, callback))
        })
        .collect();
    let mut progress = false;
    for (owner, token, cap, callback) in callbacks {
        // A copied function pointer remains callable only through the module
        // lifecycle gate; a concurrent unload refuses entry before unmapping.
        if cap.invoke(DeviceOp(|| ())).is_ok() {
            progress |= call_module_callback(owner, callback, token) > 0;
        }
    }
    progress
}

fn smoke_module_irq_and_drain() -> narf_kernel_test::TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kt_assert_eq, TestResult};
    const OWNER: u64 = 0xffff_ffd0;
    const TOKEN: u64 = 0xffff_ffd1;
    static CALLS: AtomicU32 = AtomicU32::new(0);
    extern "C" fn callback(token: u64) -> i32 {
        if token != TOKEN || DEVICE_CTXS.try_lock().is_none() {
            return -5;
        }
        CALLS.fetch_add(1, Ordering::Relaxed);
        1
    }
    fn gate(owner: u64, cb: ModuleCallbackFn, token: u64) -> i32 {
        if owner == OWNER {
            cb(token)
        } else {
            -19
        }
    }
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            MODULE_CALLBACK_CALL_GATE.store(self.0, Ordering::Release);
        }
    }
    let Some((name, index)) = __install_module_netif_for_test(OWNER, TOKEN, [2, 7, 8, 9, 10, 11])
    else {
        return TestResult::Fail("IRQ/drain fixture unavailable");
    };
    let _restore = Restore(MODULE_CALLBACK_CALL_GATE.swap(gate as usize, Ordering::AcqRel));
    let mut registers = alloc::boxed::Box::new([u32::MAX; 16]);
    let result = (|| {
        kt_assert_eq!(
            module_netif_set_rx_drain(OWNER + 1, TOKEN, index, callback),
            -19
        );
        kt_assert_eq!(
            module_netif_set_rx_drain(OWNER, TOKEN, index + 1, callback),
            -22
        );
        kt_assert_eq!(module_netif_set_rx_drain(OWNER, TOKEN, index, callback), 0);
        CALLS.store(0, Ordering::Relaxed);
        kt_assert_eq!(drain(), true);
        kt_assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        kt_assert_eq!(
            module_netif_set_link_info(OWNER, TOKEN, index, true, 2500, 3),
            -22
        );
        kt_assert_eq!(
            module_netif_set_link_info(OWNER + 1, TOKEN, index, true, 2500, 2),
            -19
        );
        kt_assert_eq!(
            module_netif_set_link_info(OWNER, TOKEN, index, true, 2500, 2),
            0
        );
        let snapshot = narf_net::iface::snapshot_all()
            .into_iter()
            .find(|i| i.name == name)
            .unwrap();
        kt_assert_eq!(snapshot.speed_mbps, Some(2500));
        kt_assert_eq!(snapshot.duplex, Some(narf_net::iface::LinkDuplex::Full));
        kt_assert_eq!(
            module_netif_set_link_info(OWNER, TOKEN, index, false, 2500, 2),
            0
        );
        let snapshot = narf_net::iface::snapshot_all()
            .into_iter()
            .find(|i| i.name == name)
            .unwrap();
        kt_assert_eq!(snapshot.speed_mbps, None);
        kt_assert_eq!(snapshot.duplex, None);
        let Ok(vector) = narf_interrupts::vector::alloc() else {
            return TestResult::Fail("no IRQ vector");
        };
        {
            let mut contexts = DEVICE_CTXS.lock();
            let ctx = contexts.iter_mut().find(|c| c.token == TOKEN).unwrap();
            ctx.bars.push(crate::bar::MmioRegion {
                phys: narf_memory::PhysAddr::new(0),
                virt: registers.as_mut_ptr() as u64,
                len: 64,
                kind: crate::bar::BarKind::Mmio32 {
                    prefetchable: false,
                },
            });
            ctx.irqs.push(ModuleIrq {
                table_idx: 0,
                vector,
                callback: None,
                cookie: 0,
                callback_id: 0,
                mask: None,
            });
        }
        narf_interrupts::install_handler_named(
            vector,
            MODULE_IRQ_HANDLER_NAME,
            TOKEN,
            module_irq_claim_stub,
        );
        let vector = u16::from(vector);
        kt_assert_eq!(
            module_irq_mask_on_entry(OWNER + 1, TOKEN, vector, 1, 0x38),
            -19
        );
        kt_assert_eq!(module_irq_mask_on_entry(OWNER, TOKEN, vector, 0, 0x38), -22);
        kt_assert_eq!(module_irq_mask_on_entry(OWNER, TOKEN, vector, 1, 0x39), -22);
        kt_assert_eq!(module_irq_mask_on_entry(OWNER, TOKEN, vector, 1, 64), -22);
        kt_assert_eq!(
            module_irq_mask_on_entry(OWNER, TOKEN, vector + 1, 1, 0x38),
            -22
        );
        kt_assert_eq!(module_irq_mask_on_entry(OWNER, TOKEN, vector, 1, 0x38), 0);
        narf_interrupts::on_irq(vector as u8);
        // SAFETY: the fake BAR is this live, aligned allocation.
        kt_assert_eq!(unsafe { registers.as_ptr().add(14).read_volatile() }, 0);
        kt_assert_eq!(registers[13], u32::MAX);
        kt_assert_eq!(registers[15], u32::MAX);
        kt_assert_eq!(
            module_spawn_irq_poller(OWNER, TOKEN, vector + 1, callback, TOKEN),
            -22
        );
        kt_assert_eq!(
            module_spawn_irq_poller(OWNER, TOKEN, vector, callback, TOKEN),
            0
        );
        kt_assert_eq!(
            module_spawn_irq_poller(OWNER, TOKEN, vector, callback, TOKEN),
            -16
        );
        let id = DEVICE_CTXS
            .lock()
            .iter()
            .find(|c| c.token == TOKEN)
            .unwrap()
            .poller
            .unwrap()
            .callback_id;
        clear_poller(OWNER, TOKEN, id);
        {
            let contexts = DEVICE_CTXS.lock();
            let ctx = contexts.iter().find(|c| c.token == TOKEN).unwrap();
            kt_assert_eq!(ctx.poller.is_none(), true);
            kt_assert_eq!(ctx.irqs[0].callback.is_none(), true);
            kt_assert_eq!(ctx.irqs[0].mask, Some((1, 0x38)));
        }
        // During the initcalls the poller waits for their end: it has no irq
        // thread yet.
        let threads = || narf_interrupts::irq_thread::irq_threads(vector as u8).len();
        let before = threads();
        narf_scheduler::__hold_boot_tasks_for_test();
        let held = module_spawn_irq_poller(OWNER, TOKEN, vector, callback, TOKEN);
        let during = threads();
        narf_scheduler::release_boot_tasks();
        kt_assert_eq!(held, 0);
        kt_assert_eq!(during <= before, true);
        TestResult::Pass
    })();
    __remove_module_device_for_test(TOKEN);
    CALLS.store(0, Ordering::Relaxed);
    if drain() || CALLS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("drain called retired device");
    }
    result
}
narf_kernel_test::kernel_test_in!("bus/module-irq", smoke_module_irq_and_drain);
