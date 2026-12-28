// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DRM-core host for the GPU-class module datapath ABI (#1027, #3976).
//!
//! `narf_modules::kabi_gpu` owns bind identity: register stamps a
//! monotonic generation, and every export/upcall must present it. This
//! module is the other side of that seam — the in-tree DRM core installs
//! [`kabi_gpu::HostServices`] here, so a loadable GPU driver's scanout
//! publish reaches a real host instead of failing `-ENODEV` for want of
//! one. It is deliberately first-customer-agnostic: no intel/amdgpu (or
//! nvidia/bochs) code, no vendor feature gate, and nothing allocates
//! until a module actually binds.
//!
//! ## What publish means today — and what it does not
//!
//! Publish records the module's scanout geometry in the DRM core,
//! fenced on the bind generation, and withdraw/retire removes it
//! before the module's text unmaps (the loader's retire sweep calls
//! through `kabi_gpu` into here). That is the registration half of the
//! Linux framebuffer-ownership rule (console follows the currently
//! registered framebuffer; boot fb is the fallback — see the #1027
//! design comment and `modules/DATAPATH_ABI_DESIGN.md`).
//!
//! It is **not** console takeover, and this module does not pretend
//! otherwise: ABI v1's `ScanoutDesc` carries geometry only, no
//! framebuffer memory handle the console could walk. Naming that
//! memory (generic DMA handle vs VRAM/BAR offset) is first-customer
//! dependent — intel scanout lives in the GMADR aperture, amdgpu's in
//! VRAM — so the fb-handle shape lands with the first customer's probe
//! conversion, and only then does publish register a framebuffer the
//! console rebinds to. Until then the console stays on the boot
//! framebuffer, no DRM card is registered for a module bind, and a
//! published geometry is a DRM-core record other kernel layers query
//! through [`module_gpu_binds`], never a surface anyone dereferences.
//!
//! Linux reference: `drm_dev_register`/`register_framebuffer`
//! (`drivers/gpu/drm/drm_drv.c`, `drivers/video/fbdev/core/fbmem.c`) —
//! registration is what later console binding follows; fbcon holds no
//! module reference because it unbinds on unregister, which is why
//! retire here must withdraw the record before unmap.

extern crate alloc;

use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;
use narf_modules::kabi_gpu::{self, ModuleGpuIo};
use narf_modules::kabi_gpu_abi::ScanoutDesc;

const ENODEV: i32 = -19;
const EBUSY: i32 = -16;
/// Linux `ESTALE`: the generation presented is not the current bind
/// generation for this owner/token.
const ESTALE: i32 = -116;

/// One module GPU bind as the DRM core sees it. Identity is
/// `(owner, token, generation)` — after retire, a rebind of the same
/// owner/token carries a new generation and every operation naming the
/// old one fails `-ESTALE` instead of acting on the new binding.
#[derive(Debug)]
struct Bind {
    owner: u64,
    token: u64,
    generation: u64,
    caps: u32,
    /// The generation-stamped handle back into the module. `None` only
    /// in host unit tests, which exercise the registry logic without a
    /// live module image; production binds always carry it.
    io: Option<ModuleGpuIo>,
    scanout: Option<ScanoutDesc>,
    /// Last recorded submission sequence (ABI v2); monotonic per
    /// bind, a replayed or regressed sequence is refused.
    last_submit_seq: u64,
}

/// Snapshot of one module GPU bind for kernel-side consumers (the fb /
/// console layer, diagnostics). Carries no pointer into module memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleGpuBindSnapshot {
    pub owner: u64,
    pub token: u64,
    pub generation: u64,
    pub caps: u32,
    pub scanout: Option<ScanoutDesc>,
}

#[derive(Debug, Default)]
struct HostState {
    binds: narf_lib::tcb_arena::TcbVec<Bind>,
}

impl HostState {
    fn bind(
        &mut self,
        owner: u64,
        token: u64,
        generation: u64,
        caps: u32,
        io: Option<ModuleGpuIo>,
    ) -> i32 {
        // `kabi_gpu` already fences duplicate binds; the host refuses
        // again rather than trusting its caller, so a second bind can
        // never silently replace the first one's generation.
        if self
            .binds
            .iter()
            .any(|bind| bind.owner == owner && bind.token == token)
        {
            return EBUSY;
        }
        self.binds.push(Bind {
            owner,
            token,
            generation,
            caps,
            io,
            scanout: None,
            last_submit_seq: 0,
        });
        0
    }

    fn find_mut(&mut self, owner: u64, token: u64, generation: u64) -> Result<&mut Bind, i32> {
        let Some(bind) = self
            .binds
            .iter_mut()
            .find(|bind| bind.owner == owner && bind.token == token)
        else {
            return Err(ENODEV);
        };
        if bind.generation != generation {
            return Err(ESTALE);
        }
        Ok(bind)
    }

    fn scanout_publish(
        &mut self,
        owner: u64,
        token: u64,
        generation: u64,
        desc: ScanoutDesc,
    ) -> i32 {
        // Geometry was validated kernel-side in `kabi_gpu` before the
        // host call; re-validate so the host record never trusts a
        // caller that skipped it.
        if let Err(errno) = desc.validate() {
            return errno;
        }
        let bind = match self.find_mut(owner, token, generation) {
            Ok(bind) => bind,
            Err(errno) => return errno,
        };
        if let Some(io) = &bind.io {
            if !io.is_live() {
                return ENODEV;
            }
        }
        // A republish under the same generation is a modeset change:
        // replace the recorded geometry, keep the bind.
        bind.scanout = Some(desc);
        0
    }

    fn submit(&mut self, owner: u64, token: u64, generation: u64, bytes: u64, seq: u64) -> i32 {
        if bytes == 0 || seq == 0 {
            return -22; // EINVAL
        }
        let bind = match self.find_mut(owner, token, generation) {
            Ok(bind) => bind,
            Err(errno) => return errno,
        };
        if seq <= bind.last_submit_seq {
            return -22; // EINVAL: sequence must advance
        }
        bind.last_submit_seq = seq;
        0
    }

    fn scanout_unpublish(&mut self, owner: u64, token: u64, generation: u64) -> i32 {
        match self.find_mut(owner, token, generation) {
            Ok(bind) => {
                bind.scanout = None;
                0
            }
            Err(errno) => errno,
        }
    }

    fn retire_token(&mut self, owner: u64, token: u64) {
        // Remove first: from here the generation is permanently stale,
        // and no later publish/unpublish/quiesce can act on this bind.
        // No module callback runs in retire — on the unload path the
        // module's exit handler already had its chance to quiesce, and
        // its text is about to be unmapped.
        self.binds
            .retain(|bind| !(bind.owner == owner && bind.token == token));
    }

    fn retire_owner(&mut self, owner: u64) {
        self.binds.retain(|bind| bind.owner != owner);
    }

    fn snapshots(&self) -> Vec<ModuleGpuBindSnapshot> {
        self.binds
            .iter()
            .map(|bind| ModuleGpuBindSnapshot {
                owner: bind.owner,
                token: bind.token,
                generation: bind.generation,
                caps: bind.caps,
                scanout: bind.scanout,
            })
            .collect()
    }
}

/// Lazily populated: an empty `Vec` in a static, so installing the host
/// (and booting with no GPU module ever loaded) allocates nothing.
static STATE: IrqSafeSpinLock<HostState> = IrqSafeSpinLock::new(HostState {
    binds: narf_lib::tcb_arena::TcbVec::new(),
});

fn host_bind(owner: u64, token: u64, io: ModuleGpuIo) -> i32 {
    STATE
        .lock()
        .bind(owner, token, io.generation(), io.caps(), Some(io))
}

fn host_scanout_publish(owner: u64, token: u64, generation: u64, desc: ScanoutDesc) -> i32 {
    STATE.lock().scanout_publish(owner, token, generation, desc)
}

fn host_submit(owner: u64, token: u64, generation: u64, bytes: u64, seq: u64) -> i32 {
    STATE.lock().submit(owner, token, generation, bytes, seq)
}

fn host_scanout_unpublish(owner: u64, token: u64, generation: u64) -> i32 {
    STATE.lock().scanout_unpublish(owner, token, generation)
}

fn host_retire_token(owner: u64, token: u64) {
    STATE.lock().retire_token(owner, token);
}

fn host_retire_owner(owner: u64) {
    STATE.lock().retire_owner(owner);
}

/// Install the DRM core as the GPU module host. Called once from
/// [`crate::register_initcalls`] at composition time — before any
/// module can load, vendor-feature independent, allocating nothing.
pub(crate) fn install() {
    kabi_gpu::install_host(kabi_gpu::HostServices {
        bind: host_bind,
        scanout_publish: host_scanout_publish,
        scanout_unpublish: host_scanout_unpublish,
        submit: host_submit,
        retire_token: host_retire_token,
        retire_owner: host_retire_owner,
    });
}

/// Every current module GPU bind, with its published scanout geometry
/// if any. Empty until a GPU module binds.
pub fn module_gpu_binds() -> Vec<ModuleGpuBindSnapshot> {
    STATE.lock().snapshots()
}

/// The scanout geometry `owner`/`token` published under exactly
/// `generation`, or `None` if there is no such bind, the generation is
/// stale, or nothing is published.
pub fn module_gpu_scanout(owner: u64, token: u64, generation: u64) -> Option<ScanoutDesc> {
    STATE
        .lock()
        .binds
        .iter()
        .find(|bind| bind.owner == owner && bind.token == token && bind.generation == generation)
        .and_then(|bind| bind.scanout)
}

/// Ask a bound module to quiesce (stop DMA/submission, release
/// scanout), fenced on the bind generation: a stale generation gets
/// `-ESTALE` and the module is never called.
pub fn quiesce_module_gpu(owner: u64, token: u64, generation: u64) -> i32 {
    let io = {
        let state = STATE.lock();
        let Some(bind) = state
            .binds
            .iter()
            .find(|bind| bind.owner == owner && bind.token == token)
        else {
            return ENODEV;
        };
        if bind.generation != generation {
            return ESTALE;
        }
        bind.io
    };
    match io {
        Some(io) => io.quiesce(),
        None => ENODEV,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use narf_modules::kabi_gpu_abi::{caps, fourcc};

    fn desc() -> ScanoutDesc {
        ScanoutDesc {
            width: 1920,
            height: 1080,
            stride: 1920 * 4,
            format: fourcc::XRGB8888,
            fb_dma: 0,
            fb_offset: 0,
        }
    }

    #[test]
    fn publish_records_geometry_and_unpublish_withdraws_it() {
        let mut state = HostState::default();
        assert_eq!(state.bind(7, 11, 100, caps::SCANOUT, None), 0);
        // Duplicate bind of the same context is refused, not replaced.
        assert_eq!(state.bind(7, 11, 101, caps::SCANOUT, None), EBUSY);
        assert_eq!(state.scanout_publish(7, 11, 100, desc()), 0);
        let snapshots = state.snapshots();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].generation, 100);
        assert_eq!(snapshots[0].scanout, Some(desc()));
        // Republish under the same generation replaces the geometry.
        let smaller = ScanoutDesc {
            width: 1280,
            height: 720,
            stride: 1280 * 4,
            ..desc()
        };
        assert_eq!(state.scanout_publish(7, 11, 100, smaller), 0);
        assert_eq!(state.snapshots()[0].scanout, Some(smaller));
        assert_eq!(state.scanout_unpublish(7, 11, 100), 0);
        assert_eq!(state.snapshots()[0].scanout, None);
        // Unpublish is idempotent under the current generation.
        assert_eq!(state.scanout_unpublish(7, 11, 100), 0);
    }

    #[test]
    fn stale_generation_cannot_act_on_a_rebind() {
        let mut state = HostState::default();
        assert_eq!(state.bind(7, 11, 100, caps::SCANOUT, None), 0);
        assert_eq!(state.scanout_publish(7, 11, 100, desc()), 0);
        state.retire_token(7, 11);
        assert!(state.snapshots().is_empty());
        // Same owner/token rebinds under a new generation; every
        // operation naming the retired generation is stale.
        assert_eq!(state.bind(7, 11, 101, caps::SCANOUT, None), 0);
        assert_eq!(state.scanout_publish(7, 11, 100, desc()), ESTALE);
        assert_eq!(state.scanout_unpublish(7, 11, 100), ESTALE);
        assert_eq!(state.snapshots()[0].scanout, None);
        assert_eq!(state.scanout_publish(7, 11, 101, desc()), 0);
    }

    #[test]
    fn unknown_bind_and_bad_geometry_are_refused() {
        let mut state = HostState::default();
        assert_eq!(state.scanout_publish(7, 11, 100, desc()), ENODEV);
        assert_eq!(state.scanout_unpublish(7, 11, 100), ENODEV);
        assert_eq!(state.bind(7, 11, 100, caps::SCANOUT, None), 0);
        let bad = ScanoutDesc {
            stride: 1920 * 4 - 4,
            ..desc()
        };
        assert_eq!(state.scanout_publish(7, 11, 100, bad), -22);
        assert_eq!(state.snapshots()[0].scanout, None);
    }

    #[test]
    fn submit_sequence_must_advance_and_is_generation_fenced() {
        let mut state = HostState::default();
        assert_eq!(
            state.bind(7, 11, 100, caps::SCANOUT | caps::SUBMIT, None),
            0
        );
        assert_eq!(state.submit(7, 11, 100, 4096, 1), 0);
        assert_eq!(state.submit(7, 11, 100, 4096, 1), -22);
        assert_eq!(state.submit(7, 11, 99, 4096, 2), ESTALE);
        assert_eq!(state.submit(7, 11, 100, 4096, 2), 0);
    }

    #[test]
    fn retire_owner_withdraws_only_that_owner() {
        let mut state = HostState::default();
        assert_eq!(state.bind(7, 11, 100, caps::SCANOUT, None), 0);
        assert_eq!(state.bind(7, 12, 101, caps::SCANOUT, None), 0);
        assert_eq!(state.bind(8, 11, 102, caps::SCANOUT, None), 0);
        assert_eq!(state.scanout_publish(8, 11, 102, desc()), 0);
        state.retire_owner(7);
        let snapshots = state.snapshots();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].owner, 8);
        assert_eq!(snapshots[0].scanout, Some(desc()));
        // Retiring an owner with no binds is a no-op (the unload sweep
        // calls it unconditionally).
        state.retire_owner(7);
        state.retire_token(7, 11);
        assert_eq!(state.snapshots().len(), 1);
    }
}
