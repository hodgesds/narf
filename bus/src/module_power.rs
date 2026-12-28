// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI power operations for a live module-owned endpoint.
use super::*;
use crate::pci::device_power::DevicePower;

/// Copy endpoint authority for kernel PM adapters. Never expose the cap to
/// module text; every operation still enters the owner's live call gate.
pub fn module_power_device(
    owner: u64,
    token: u64,
) -> Option<(Cap<BusDeviceCap, Write>, BusDevice)> {
    let contexts = DEVICE_CTXS.lock();
    let ctx = contexts
        .iter()
        .find(|c| c.owner == owner && c.token == token)?;
    ctx.cap.invoke(DeviceOp(|| ())).ok()?;
    Some((ctx.cap, ctx.device))
}

/// 0=save/park, 1=D3hot (arg 0=no PME,1=runtime PME,2=platform-owned
/// PME), 2=D0/restore, 3=enable mastering, 4=PME pending, 5=ASPM policy.
pub fn module_pci_power(owner: u64, token: u64, op: u32, arg: u32) -> i32 {
    let power = {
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
        if ctx.msi.is_some() {
            return -95;
        } // MSI-X or timer polling only.
        if op == 0 {
            ctx.power_parked = true;
            if ctx.saved_msix.is_none() {
                if let Some(table) = &mut ctx.msix {
                    // SAFETY: driver masked its sources; context owns the table.
                    match ctx.cap.invoke(DeviceOp(|| {
                        // SAFETY: this context owns the masked live table.
                        unsafe { table.save_power_state() }
                    })) {
                        Ok(Ok(saved)) => ctx.saved_msix = Some(saved),
                        _ => return -5,
                    }
                }
            }
        }
        ctx.power
            .get_or_insert_with(|| {
                narf_lib::tcb_arena::TcbArc::new(DevicePower::new(ctx.cap, ctx.device))
            })
            .clone()
    };
    // No global context lock during a posted-write settle or sleep pumps.
    let result = match op {
        0 => power.park(),
        1 => power.suspend(arg),
        2 => power.resume(),
        3 => power.enable(),
        4 => return power.wake_pending().map(i32::from).unwrap_or(-5),
        5 => return power.aspm_enabled().map(i32::from).unwrap_or(-5),
        6 => power.disable_l1(),
        _ => return -22,
    };
    if result.is_err() {
        return -5;
    }
    if op == 2 || op == 3 {
        let mut contexts = DEVICE_CTXS.lock();
        let Some(ctx) = contexts
            .iter_mut()
            .find(|c| c.owner == owner && c.token == token)
        else {
            return -19;
        };
        if op == 2 {
            if let (Some(table), Some(saved)) = (&mut ctx.msix, &ctx.saved_msix) {
                // SAFETY: D0 and BARs restored, device sources still masked.
                if !matches!(
                    ctx.cap.invoke(DeviceOp(|| {
                        // SAFETY: restored BARs, sources still masked.
                        unsafe { table.restore_power_state(saved) }
                    })),
                    Ok(Ok(()))
                ) {
                    return -5;
                }
            }
        } else {
            ctx.saved_msix = None;
            ctx.power_parked = false;
        }
    }
    0
}
