// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module datapath: bind the aux node, register as its clock
//! provider, drive `AUX_ENABLES` from the provider callback.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_module_rt::sync::SleepingLock;

use crate::dt::{clk, ffi, register_dt, DtDevice, Lock};
use crate::{enable_bit, REG_ENABLES, REG_WINDOW};

struct AuxClk {
    dev: DtDevice,
    parent: Option<(u32, Vec<u32>)>,
    /// Gates whose parent reference this provider holds (bit per
    /// clock id), so the combined consumer KABI stays balanced. Held
    /// while the parent is prepared, which may sleep.
    parent_held: SleepingLock<u32>,
    /// Serialises the `AUX_ENABLES` read-modify-write.
    gate_lock: Lock<()>,
}

impl core::fmt::Debug for AuxClk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuxClk").finish_non_exhaustive()
    }
}

static DEVICES: Lock<Vec<Arc<AuxClk>>> = Lock::new(Vec::new());

impl AuxClk {
    fn set_gate(&self, bit: u32, on: bool) {
        let _guard = self.gate_lock.lock();
        let enables = self.dev.read32(REG_ENABLES);
        let next = if on { enables | bit } else { enables & !bit };
        if next != enables {
            self.dev.write32(REG_ENABLES, next);
        }
    }

    fn parent_acquire(&self, id: u32) -> Result<(), i32> {
        let Some((phandle, spec)) = &self.parent else {
            return Ok(());
        };
        let mut held = self.parent_held.lock();
        if *held & (1 << id) == 0 {
            clk::prepare_enable(*phandle, spec)?;
            *held |= 1 << id;
        }
        Ok(())
    }

    fn parent_release(&self, id: u32) {
        let Some((phandle, spec)) = &self.parent else {
            return;
        };
        let mut held = self.parent_held.lock();
        if *held & (1 << id) != 0 {
            *held &= !(1 << id);
            let _ = clk::disable_unprepare(*phandle, spec);
        }
    }

    fn op(&self, op: u32, specifier: &[u32], value: &mut u64) -> i32 {
        let Some(bit) = enable_bit(specifier) else {
            return -22;
        };
        let id = specifier[0];
        match op {
            // rate: a gate passes its parent's rate through; no
            // parent, no stated rate (-ENODATA), never a guess.
            0 => match &self.parent {
                Some((phandle, spec)) => match clk::rate(*phandle, spec) {
                    Ok(hz) => {
                        *value = hz;
                        0
                    }
                    Err(e) => e,
                },
                None => -61,
            },
            // set_rate / round_rate: gates cannot move.
            1 | 2 => -95,
            // prepare: acquire the parent (combined KABI, see
            // crate docs).
            3 => self.parent_acquire(id).map_or_else(|e| e, |()| 0),
            // unprepare: drop the parent reference.
            4 => {
                self.parent_release(id);
                0
            }
            // enable: the parent is held since prepare.
            5 => {
                self.set_gate(bit, true);
                0
            }
            // disable: gate bit off; parent drops at unprepare.
            6 => {
                self.set_gate(bit, false);
                0
            }
            _ => -22,
        }
    }
}

extern "C" fn clk_callback(
    cookie: u64,
    op: u32,
    spec: *const u32,
    spec_len: usize,
    value: *mut u64,
) -> i32 {
    if spec_len > 8 || (spec_len > 0 && spec.is_null()) || value.is_null() {
        return -22;
    }
    let Some(dev) = DEVICES
        .lock()
        .iter()
        .find(|d| d.dev.token == cookie)
        .cloned()
    else {
        return -19;
    };
    // SAFETY: the kernel adapter passes a live specifier slice and
    // value word for this synchronous call.
    let specifier = if spec_len == 0 {
        &[][..]
    } else {
        unsafe { core::slice::from_raw_parts(spec, spec_len) }
    };
    // SAFETY: as above.
    dev.op(op, specifier, unsafe { &mut *value })
}

extern "C" fn probe(token: u64, _reserved: u64) -> i32 {
    let dev = DtDevice::new(token);
    if dev.reg_len().is_none_or(|len| len < REG_WINDOW) {
        return -19;
    }
    if dev.prop_u32("#clock-cells") != Some(1) || dev.phandle() == 0 {
        return -19;
    }
    let parent = dev.clock();
    let aux = Arc::new(AuxClk {
        dev,
        parent,
        parent_held: SleepingLock::new(0),
        gate_lock: Lock::new(()),
    });
    DEVICES.lock().push(aux.clone());
    // SAFETY: static callback; unload unregisters before unmap.
    let rc = unsafe {
        ffi::narf_clk_register_provider(token, clk_callback as *const () as usize, token)
    };
    if rc != 0 {
        DEVICES.lock().retain(|d| d.dev.token != token);
        return rc;
    }
    narf_module_rt::printkln!(
        "bcm2835-aux-clk: provider registered (parent {})",
        if aux.parent.is_some() {
            "resolved"
        } else {
            "unresolved, rates defer"
        }
    );
    0
}

pub fn register() -> i32 {
    register_dt(b"bcm2835-aux-clk", crate::COMPATIBLE.as_bytes(), probe)
}

pub fn exit() {
    let devices = core::mem::take(&mut *DEVICES.lock());
    for aux in devices {
        // SAFETY: token belongs to this module's registration.
        let _ = unsafe { ffi::narf_clk_unregister_provider(aux.dev.token) };
        for id in 0..crate::CLOCK_COUNT {
            if let Some(bit) = enable_bit(&[id]) {
                aux.set_gate(bit, false);
            }
            aux.parent_release(id);
        }
    }
}
