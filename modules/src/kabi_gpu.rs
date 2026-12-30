// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GPU-class module bind registry: the kernel side of the datapath ABI in
//! `kabi_gpu_abi` (issue #1027, design in `modules/DATAPATH_ABI_DESIGN.md`).
//!
//! A loadable GPU driver (intel/amdgpu first customers, Daniel's call
//! which) binds against the PCI device context its probe received. The
//! bind stamps a monotonic **generation**; every later operation —
//! scanout publish/unpublish, unregister, host upcalls — must present
//! that generation, and retire (remove, context loss, unload sweep)
//! invalidates it permanently. A stale handle from a previous bind of
//! the same owner/token therefore fails `-ESTALE` instead of acting on
//! the new binding: the fleet generation-identity rule, not a boolean
//! liveness flag.
//!
//! The DRM/display core installs [`HostServices`] (the `kabi_hci` seam:
//! the loader must not depend on the GPU facade) from
//! `narf_drivers_gpu::drm_module_host`, at composition time and
//! vendor-feature independent. With no host installed (a kernel built
//! without the GPU facade), binding records identity only and scanout
//! publish fails `-ENODEV` without recording anything — registration
//! is never a fake modeset, and a probe must not claim the display
//! until publish succeeds. Publish records the scanout geometry in
//! the DRM core; it is not console takeover, which additionally needs
//! a framebuffer memory handle in the descriptor (first-customer
//! slice — see `drm_module_host`). BAR/MMIO/IRQ/MSI/DMA/firmware
//! already cross the boundary through the generic exports; this registry adds the class surfaces
//! that were missing: bind identity, scanout/console handoff, quiesce.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_bus::driver_match::{module_device_live, module_pci_device};
use narf_lib::sync::IrqSafeSpinLock;

use crate::kabi_gpu_abi::{caps, is_display_class, op, ScanoutDesc};

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EBUSY: i32 = -16;
/// Linux `ESTALE` (`include/uapi/asm-generic/errno.h`): the generation a
/// caller presented is not the current bind generation.
const ESTALE: i32 = -116;

type GpuCallback = extern "C" fn(u64, u64, u32, u64) -> i32;

struct Binding {
    owner: u64,
    token: u64,
    generation: u64,
    caps: u32,
    scanout: Option<ScanoutDesc>,
}

static BINDINGS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Binding>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
/// Monotonic bind generation source. Never reused, never 0 (0 means "no
/// bind" to callers), so a retired generation can never alias a later one.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn next_generation() -> u64 {
    loop {
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::AcqRel);
        if generation != 0 {
            return generation;
        }
    }
}

/// Host-side handle to one module GPU bind, captured at registration.
/// Liveness is generation identity plus the device context: after retire
/// or rebind this handle is permanently dead even if the same
/// owner/token binds again.
#[derive(Clone, Copy, Debug)]
pub struct ModuleGpuIo {
    owner: u64,
    token: u64,
    generation: u64,
    caps: u32,
    callback: GpuCallback,
}

impl ModuleGpuIo {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn caps(&self) -> u32 {
        self.caps
    }

    /// Whether this handle still names the current bind of a live device
    /// context.
    pub fn is_live(&self) -> bool {
        module_device_live(self.owner, self.token)
            && BINDINGS.lock().iter().any(|binding| {
                binding.owner == self.owner
                    && binding.token == self.token
                    && binding.generation == self.generation
            })
    }

    /// Ask the module to quiesce (stop DMA/submission, release scanout).
    /// Refuses with `-ESTALE` on a retired/rebound generation instead of
    /// calling into a binding that no longer exists.
    /// Notify the module a submission was recorded (`op::SUBMIT`,
    /// arg = sequence), generation-fenced like quiesce.
    pub fn submit(&self, seq: u64) -> i32 {
        if !self.is_live() {
            return ESTALE;
        }
        crate::call_in_module_context(self.owner, || {
            (self.callback)(self.token, self.generation, op::SUBMIT, seq)
        })
    }

    pub fn quiesce(&self) -> i32 {
        if !self.is_live() {
            return ESTALE;
        }
        crate::call_in_module_context(self.owner, || {
            (self.callback)(self.token, self.generation, op::QUIESCE, 0)
        })
    }
}

/// Services the in-tree DRM/display core installs. `bind` receives the
/// generation-stamped handle; `scanout_publish` records the published
/// geometry in the DRM core (the registration half of the
/// framebuffer-ownership rule — console takeover follows once the
/// descriptor names framebuffer memory, boot fb is the fallback until
/// then); `retire_*` withdraw whatever the host published, before
/// the module's text is unmapped. The console holds no reference pinning
/// the module — unpublish/retire is what makes unload safe.
#[derive(Clone, Copy, Debug)]
pub struct HostServices {
    pub bind: fn(u64, u64, ModuleGpuIo) -> i32,
    pub scanout_publish: fn(u64, u64, u64, ScanoutDesc) -> i32,
    pub scanout_unpublish: fn(u64, u64, u64) -> i32,
    /// Record a submission (bytes, sequence) for the bind; the
    /// host fences its own record on the generation.
    pub submit: fn(u64, u64, u64, u64, u64) -> i32,
    pub retire_token: fn(u64, u64),
    pub retire_owner: fn(u64),
}

static HOST: IrqSafeSpinLock<Option<HostServices>> = IrqSafeSpinLock::new(None);

/// Install the DRM/display core's GPU module services.
pub fn install_host(services: HostServices) {
    *HOST.lock() = Some(services);
}

fn callback_in_image(owner: u64, callback: usize) -> bool {
    crate::registry::lookup_by_id(crate::symbols::ModuleId(owner)).is_some_and(|module| {
        module.image.lock().as_ref().is_some_and(|image| {
            (callback as u64)
                .checked_sub(image.base)
                .is_some_and(|offset| offset < image.len() as u64)
        })
    })
}

/// Bind `owner`'s display-class PCI context `token`. On success returns
/// the stamped generation (> 0). Duplicate bind of the same context is
/// `-EBUSY`; a non-display function (e.g. the card's HDMI audio) is
/// `-ENODEV`; unknown cap bits are `-EINVAL`.
pub(crate) fn register(
    owner: u64,
    token: u64,
    declared_caps: u32,
    callback: usize,
) -> Result<u64, i32> {
    if declared_caps & !caps::KNOWN != 0 || callback == 0 {
        return Err(EINVAL);
    }
    let Some((device, _)) = module_pci_device(owner, token) else {
        return Err(ENODEV);
    };
    if !is_display_class(device.id.class) {
        return Err(ENODEV);
    }
    if !callback_in_image(owner, callback) {
        return Err(EINVAL);
    }
    // SAFETY: the address is inside the caller's live module image and it
    // promises the documented signature. The call gate pins the module
    // for each upcall, and retire removes the binding before unmap.
    let callback = unsafe { core::mem::transmute::<usize, GpuCallback>(callback) };
    let generation = next_generation();
    let io = ModuleGpuIo {
        owner,
        token,
        generation,
        caps: declared_caps,
        callback,
    };
    {
        let mut bindings = BINDINGS.lock();
        if bindings
            .iter()
            .any(|binding| binding.owner == owner && binding.token == token)
        {
            return Err(EBUSY);
        }
        bindings.push(Binding {
            owner,
            token,
            generation,
            caps: declared_caps,
            scanout: None,
        });
    }
    if !io.is_live() {
        retire_token(owner, token);
        return Err(ENODEV);
    }
    let host = *HOST.lock();
    if let Some(host) = host {
        let status = (host.bind)(owner, token, io);
        if status != 0 {
            retire_token(owner, token);
            return Err(status);
        }
    }
    Ok(generation)
}

/// Look up the current binding and fence on its generation.
fn check_generation(owner: u64, token: u64, generation: u64) -> Result<u32, i32> {
    let bindings = BINDINGS.lock();
    let Some(binding) = bindings
        .iter()
        .find(|binding| binding.owner == owner && binding.token == token)
    else {
        return Err(ENODEV);
    };
    if binding.generation != generation {
        return Err(ESTALE);
    }
    Ok(binding.caps)
}

/// Publish scanout geometry to the DRM core. Requires the `SCANOUT`
/// cap, the current generation, valid geometry, and an installed
/// display host; with no host this is `-ENODEV` and nothing is
/// recorded. The console stays on the boot framebuffer until the
/// descriptor carries a framebuffer memory handle (see the module
/// docs) — publish success means the DRM core recorded the geometry,
/// never that the console moved.
pub(crate) fn scanout_publish(owner: u64, token: u64, generation: u64, desc: ScanoutDesc) -> i32 {
    let declared = match check_generation(owner, token, generation) {
        Ok(declared) => declared,
        Err(errno) => return errno,
    };
    if declared & caps::SCANOUT == 0 {
        return EINVAL;
    }
    if let Err(errno) = desc.validate() {
        return errno;
    }
    if !module_device_live(owner, token) {
        return ENODEV;
    }
    let Some(host) = *HOST.lock() else {
        return ENODEV;
    };
    let status = (host.scanout_publish)(owner, token, generation, desc);
    if status != 0 {
        return status;
    }
    // Record only after the host accepted, and only if the bind is still
    // the same generation (retire may have raced the host call).
    let mut bindings = BINDINGS.lock();
    match bindings
        .iter_mut()
        .find(|binding| binding.owner == owner && binding.token == token)
    {
        Some(binding) if binding.generation == generation => {
            binding.scanout = Some(desc);
            0
        }
        _ => {
            drop(bindings);
            let _ = (host.scanout_unpublish)(owner, token, generation);
            ESTALE
        }
    }
}

/// Publish scanout geometry naming framebuffer memory (ABI v2):
/// `desc.fb_dma` must be a live generic DMA handle of this bind's
/// device. The host registers the framebuffer (console ownership
/// follows registration); geometry-only publish stays available
/// through [`scanout_publish`] and never takes the console.
pub(crate) fn scanout_publish_fb(
    owner: u64,
    token: u64,
    generation: u64,
    desc: ScanoutDesc,
) -> i32 {
    if desc.fb_dma == 0 {
        return EINVAL;
    }
    scanout_publish(owner, token, generation, desc)
}

/// Record a command submission for the bind (ABI v2, #3976):
/// requires the `SUBMIT` cap and the current generation; `bytes`
/// is the submitted ring occupancy and `seq` the module's
/// monotonic sequence. The host records it and the module
/// callback receives `op::SUBMIT` with `seq` so it can ring its
/// doorbell. Vendor command buffers are never parsed kernel-side.
pub(crate) fn submit(owner: u64, token: u64, generation: u64, bytes: u64, seq: u64) -> i32 {
    let declared = match check_generation(owner, token, generation) {
        Ok(declared) => declared,
        Err(errno) => return errno,
    };
    if declared & caps::SUBMIT == 0 || bytes == 0 {
        return EINVAL;
    }
    if !module_device_live(owner, token) {
        return ENODEV;
    }
    let Some(host) = *HOST.lock() else {
        return ENODEV;
    };
    (host.submit)(owner, token, generation, bytes, seq)
}

/// Withdraw a published scanout; the console falls back to the boot fb.
pub(crate) fn scanout_unpublish(owner: u64, token: u64, generation: u64) -> i32 {
    if let Err(errno) = check_generation(owner, token, generation) {
        return errno;
    }
    let had_scanout = {
        let mut bindings = BINDINGS.lock();
        match bindings
            .iter_mut()
            .find(|binding| binding.owner == owner && binding.token == token)
        {
            Some(binding) if binding.generation == generation => binding.scanout.take().is_some(),
            _ => return ESTALE,
        }
    };
    if had_scanout {
        if let Some(host) = *HOST.lock() {
            return (host.scanout_unpublish)(owner, token, generation);
        }
    }
    0
}

/// Voluntary unbind by the module, fenced on the current generation.
pub(crate) fn unregister(owner: u64, token: u64, generation: u64) -> i32 {
    if let Err(errno) = check_generation(owner, token, generation) {
        return errno;
    }
    retire_token(owner, token);
    0
}

/// Retire one device context's bind (remove, context loss, unload
/// sweep): withdraw any published scanout through the host, then drop
/// the binding so its generation is permanently stale.
pub(crate) fn retire_token(owner: u64, token: u64) {
    let retired = {
        let mut bindings = BINDINGS.lock();
        bindings
            .iter()
            .position(|binding| binding.owner == owner && binding.token == token)
            .map(|index| bindings.swap_remove(index))
    };
    if let Some(binding) = retired {
        let host = *HOST.lock();
        if let Some(host) = host {
            if binding.scanout.is_some() {
                let _ = (host.scanout_unpublish)(owner, token, binding.generation);
            }
            (host.retire_token)(owner, token);
        }
    }
}

/// Retire every bind an owner holds (module unload sweep).
pub(crate) fn retire_owner(owner: u64) {
    let tokens: Vec<u64> = BINDINGS
        .lock()
        .iter()
        .filter(|binding| binding.owner == owner)
        .map(|binding| binding.token)
        .collect();
    for token in tokens {
        retire_token(owner, token);
    }
    if let Some(host) = *HOST.lock() {
        (host.retire_owner)(owner);
    }
}

/// GPU module scanout publish gate over the DRM HostServices seam: a stale
/// generation or retiring module never publishes, an unbound module is
/// refused, a geometry-only descriptor publishes without console takeover,
/// and a mapped framebuffer with console ownership requires the handoff
/// first.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuModulePublishInput {
    /// generation current.
    pub generation_current: bool,
    /// retiring.
    pub retiring: bool,
    /// bound.
    pub bound: bool,
    /// fb mapped.
    pub fb_mapped: bool,
    /// console owned.
    pub console_owned: bool,
}

/// Outcome of the module scanout publish gate core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuModulePublishDecision {
    /// PublishScanout.
    PublishScanout,
    /// GeometryOnly.
    GeometryOnly,
    /// RequireHandoff.
    RequireHandoff,
    /// RefuseStale.
    RefuseStale,
    /// RefuseUnbound.
    RefuseUnbound,
}

/// Decide the gpu module publish outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_gpu_module_publish(input: GpuModulePublishInput) -> GpuModulePublishDecision {
    if !input.generation_current || input.retiring {
        return GpuModulePublishDecision::RefuseStale;
    }
    if !input.bound {
        return GpuModulePublishDecision::RefuseUnbound;
    }
    if !input.fb_mapped {
        return GpuModulePublishDecision::GeometryOnly;
    }
    if input.console_owned {
        return GpuModulePublishDecision::RequireHandoff;
    }
    GpuModulePublishDecision::PublishScanout
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn gpu_module_publish_decision_code(decision: GpuModulePublishDecision) -> u32 {
    match decision {
        GpuModulePublishDecision::PublishScanout => 0,
        GpuModulePublishDecision::GeometryOnly => 1,
        GpuModulePublishDecision::RequireHandoff => 2,
        GpuModulePublishDecision::RefuseStale => 3,
        GpuModulePublishDecision::RefuseUnbound => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn gpu_module_publish_is_refusal(decision: GpuModulePublishDecision) -> bool {
    matches!(
        decision,
        GpuModulePublishDecision::RefuseStale | GpuModulePublishDecision::RefuseUnbound
    )
}

#[cfg(test)]
mod gpu_module_publish_wave3700_tests {
    use super::*;

    #[test]
    fn gpu_module_publish_decision_table() {
        assert_eq!(
            decide_gpu_module_publish(GpuModulePublishInput {
                generation_current: false,
                retiring: false,
                bound: true,
                fb_mapped: true,
                console_owned: false
            }),
            GpuModulePublishDecision::RefuseStale
        );
        assert_eq!(
            decide_gpu_module_publish(GpuModulePublishInput {
                generation_current: true,
                retiring: false,
                bound: false,
                fb_mapped: true,
                console_owned: false
            }),
            GpuModulePublishDecision::RefuseUnbound
        );
        assert_eq!(
            decide_gpu_module_publish(GpuModulePublishInput {
                generation_current: true,
                retiring: false,
                bound: true,
                fb_mapped: false,
                console_owned: false
            }),
            GpuModulePublishDecision::GeometryOnly
        );
        assert_eq!(
            decide_gpu_module_publish(GpuModulePublishInput {
                generation_current: true,
                retiring: false,
                bound: true,
                fb_mapped: true,
                console_owned: true
            }),
            GpuModulePublishDecision::RequireHandoff
        );
        assert_eq!(
            decide_gpu_module_publish(GpuModulePublishInput {
                generation_current: true,
                retiring: false,
                bound: true,
                fb_mapped: true,
                console_owned: false
            }),
            GpuModulePublishDecision::PublishScanout
        );
        assert_eq!(
            gpu_module_publish_decision_code(GpuModulePublishDecision::PublishScanout),
            0
        );
        assert!(gpu_module_publish_is_refusal(
            GpuModulePublishDecision::RefuseStale
        ));
    }
}
