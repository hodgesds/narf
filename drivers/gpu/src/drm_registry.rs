// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! DRM card registry — global card table (#5565: the registry
//! buffers, the mode-state object and the node metadata live in
//! the TCB arena, so a card registered from a driver domain is
//! readable from FRAME/syscall scopes and vice versa. The
//! `Arc<dyn DrmCard>` payload itself is the named remainder:
//! `narf_lib::tcb_arena::TcbArc` is sized-only, so a trait-object
//! payload cannot move until lib grows an unsized arena Arc;
//! see `drivers/gpu/TCB_ARENA_CENSUS.md`.)
//!
//! Every GPU driver calls `register_drm_card` at probe success and gets
//! back a card-index that determines the `/dev/dri/card<N>` minor number
//! and the `/sys/class/drm/card<N>/` kobject name.
//!
//! Thread-safety: registration happens at `Stage::Subsys` (single-threaded
//! kernel init). Reads can occur from any context.
//!
//! ## Linux reference
//!
//! - `drivers/gpu/drm/drm_drv.c::drm_dev_register` — card index assignment
//!   and minor allocation.
//! - `include/drm/drm_device.h::drm_device` — the Linux analogue of
//!   `DrmCard`.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;

// ── DrmCard trait ──────────────────────────────────────────────────────────

/// Trait implemented by every registered DRM card.
///
/// The trait provides the fields that the sysfs bridge and devfs bridge
/// need. Implementations live in the per-driver source files
/// (`BochsCard` in `drm_devfs_bridge.rs`, `AmdgpuCard` inline in
/// `amdgpu.rs`, etc.).
///
/// Linux analogue: `struct drm_device` + `struct drm_driver`.
pub trait DrmCard: Send + Sync {
    /// Short name, e.g. `"card0"`. Assigned at registration time.
    fn name(&self) -> &str;

    /// Driver short-name, e.g. `"amdgpu"` or `"bochs"`.
    ///
    /// Linux ref: `drm_driver::name`.
    fn driver(&self) -> &str;

    /// PCI vendor id (16-bit), e.g. `0x1002` (AMD) or `0x1234` (bochs).
    fn vendor_id(&self) -> u16;

    /// PCI device id, e.g. `0x1636` (Renoir) or `0x1111` (bochs).
    fn device_id(&self) -> u16;

    /// PCI subsystem vendor id. `0x0000` when unknown.
    fn subsystem_vendor(&self) -> u16;

    /// PCI subsystem device id. `0x0000` when unknown.
    fn subsystem_device(&self) -> u16;

    /// VBIOS version string if the driver read it, else `None`.
    ///
    /// Linux ref: `amdgpu_device_get_vbios_version` →
    /// `/sys/class/drm/card0/device/vbios_version`.
    fn vbios_version(&self) -> Option<&str>;

    /// Current GPU busy percentage (0–100). `None` when the driver
    /// can't measure it (pre-firmware, bochs, etc.).
    ///
    /// Linux ref: `amdgpu_sysfs_get_gpu_busy_percent`.
    fn gpu_busy_percent(&self) -> Option<u32>;

    /// Current memory (UCLK) busy percentage (0-100), or `None` when
    /// the driver cannot measure it. Linux ref:
    /// `amdgpu_sysfs_get_mem_busy_percent` (the metrics table's
    /// `AverageUclkActivity`).
    fn mem_busy_percent(&self) -> Option<u32> {
        None
    }

    /// Current PCI power state string, e.g. `"D0"`. Not
    /// `power_dpm_state`: that file is the amdgpu legacy user state
    /// below, and conflating the two froze it at `"D0"`.
    fn power_state(&self) -> &str;

    /// Linux `power_dpm_state` show (`battery`/`balanced`/
    /// `performance`), or `None` when the card has no such file.
    /// Read live on every open, never frozen at registration.
    fn dpm_state(&self) -> Option<&'static str> {
        None
    }

    /// Linux `power_dpm_state` store.
    fn set_dpm_state(&self, _state: &str) -> Result<(), narf_filesystem::FsError> {
        Err(narf_filesystem::FsError::Unsupported)
    }

    /// `power_dpm_force_performance_level` show. Linux ref:
    /// `amdgpu_get_power_dpm_force_performance_level`.
    fn performance_level(&self) -> &'static str {
        "auto"
    }

    /// `power_dpm_force_performance_level` store; `Unsupported` where the
    /// driver has no runtime control.
    fn set_performance_level(&self, _level: &str) -> Result<(), narf_filesystem::FsError> {
        Err(narf_filesystem::FsError::Unsupported)
    }

    /// Linux `pp_power_profile_mode`: workload profiles, coefficients and applied marker.
    fn power_profiles(&self) -> Option<alloc::string::String> {
        None
    }
    fn set_power_profile(&self, _profile: &str) -> Result<(), narf_filesystem::FsError> {
        Err(narf_filesystem::FsError::Unsupported)
    }

    /// `pp_features` show, or `None` when the card has no PMFW feature mask.
    /// Linux ref: `amdgpu_get_pp_features`.
    fn pp_features(&self) -> Option<alloc::string::String> {
        None
    }

    /// `pp_features` store (a hex mask). Linux ref: `amdgpu_set_pp_features`.
    fn set_pp_features(&self, _mask: &str) -> Result<(), narf_filesystem::FsError> {
        Err(narf_filesystem::FsError::Unsupported)
    }

    /// Whether this card can ever report a GPU busy percentage. Separate
    /// from [`DrmCard::gpu_busy_percent`] because the sysfs file is
    /// published once at registration — before any sensor read — and must
    /// not freeze the first sample (or its absence) into the attribute.
    /// Defaults to `false`; amdgpu overrides it.
    fn gpu_busy_available(&self) -> bool {
        false
    }

    /// Whether this card can ever report a memory busy percentage;
    /// same publish-once reasoning as
    /// [`DrmCard::gpu_busy_available`].
    fn mem_busy_available(&self) -> bool {
        false
    }

    /// The `pp_dpm_*` file names this card publishes on its PCI device
    /// node, or empty when it has no DPM-table source (APU).
    /// Linux ref: `amdgpu_get_pp_dpm_sclk` and siblings.
    fn pp_dpm_names(&self) -> &'static [&'static str] {
        &[]
    }

    /// Linux `pp_dpm_*` show for one file name. A failed live read is
    /// the reader's error, not an empty string.
    fn pp_dpm(&self, _name: &str) -> Result<alloc::string::String, narf_filesystem::FsError> {
        Err(narf_filesystem::FsError::Unsupported)
    }

    /// `pp_dpm_*` store: pin one domain to a level index. `Unsupported`
    /// where the card has no level control.
    fn set_pp_dpm(&self, _name: &str, _text: &str) -> Result<(), narf_filesystem::FsError> {
        Err(narf_filesystem::FsError::Unsupported)
    }

    /// Whether this card publishes `pp_dpm_sclk`/`pp_dpm_mclk` (a DPM
    /// level table exists for GFXCLK/UCLK). Static: a populate-time live
    /// read would ask the SMU before the card is ready. Linux ref:
    /// `amdgpu_get_pp_dpm_clock`.
    fn pp_dpm_clocks(&self) -> bool {
        false
    }

    /// Live `pp_dpm_sclk` text; the read's error when the SMU cannot
    /// answer.
    fn pp_dpm_sclk(&self) -> Result<alloc::string::String, narf_filesystem::FsError> {
        Err(narf_filesystem::FsError::Unsupported)
    }

    /// Live `pp_dpm_mclk` text; the read's error when the SMU cannot
    /// answer.
    fn pp_dpm_mclk(&self) -> Result<alloc::string::String, narf_filesystem::FsError> {
        Err(narf_filesystem::FsError::Unsupported)
    }

    /// Publish this card's hwmon node under its PCI device directory
    /// (`.../device/hwmon/hwmon<N>`), the Linux path, in addition to the
    /// `/sys/class/hwmon/hwmon<N>` node the power module publishes at boot.
    /// Default: no hwmon device under the device directory.
    fn populate_hwmon_device_dir(
        &self,
        _dev_kobj: &narf_lib::tcb_arena::TcbArc<narf_filesystem::sysfs::Kobject>,
    ) {
    }

    /// Immutable, firmware-derived Intel capabilities for this card instance.
    /// This is neither an engine inventory nor a submission-readiness claim.
    #[cfg(feature = "intel")]
    fn intel_hwconfig(&self) -> Option<Arc<crate::intel_gpu_hwconfig::HardwareConfig>> {
        None
    }

    /// Observed graphics-GT fuse topology, independent of userspace admission.
    #[cfg(feature = "intel")]
    fn intel_topology(&self) -> Option<Arc<crate::intel_gpu_topology::GtTopology>> {
        None
    }

    /// Owned, zero-on-allocate local memory of a discrete card.
    #[cfg(feature = "intel")]
    fn intel_vram(&self) -> Option<narf_lib::tcb_arena::TcbArc<crate::intel_gpu_vram::Vram>> {
        None
    }

    #[cfg(feature = "intel")]
    fn intel_user_backend(
        &self,
    ) -> Option<narf_lib::tcb_arena::TcbArc<dyn crate::intel_gpu_user::UserBackend>> {
        None
    }

    /// Whether the device has a render minor (`/dev/dri/renderD<N+128>`).
    /// Linux allocates one only for a driver with `DRIVER_RENDER`; simpledrm
    /// has none, so Mesa finds no render node to bind a hardware driver to.
    fn render_node(&self) -> bool {
        true
    }

    /// The platform device the DRM minors hang off instead of a PCI function
    /// (`simple-framebuffer.0` for simpledrm). `None` for PCI cards.
    fn platform_device(&self) -> Option<PlatformDevice> {
        None
    }
}

/// A platform-bus parent for a DRM card (Linux `struct platform_device`):
/// its sysfs name (`<name>.<id>`) and the platform driver bound to it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PlatformDevice {
    /// `dev_name()`, e.g. `"simple-framebuffer.0"`.
    pub name: &'static str,
    /// `platform_driver.driver.name`, e.g. `"simple-framebuffer"`. Also the
    /// device's `platform:<driver>` modalias, as sysfb names the device
    /// after the driver it is created for.
    pub driver: &'static str,
}

// ── Global registry ────────────────────────────────────────────────────────

/// One entry in the global DRM card table.
pub struct DrmCardEntry {
    /// Assigned card index (0-based). Determines `/dev/dri/card<N>`.
    pub index: u32,
    /// The card object.
    pub card: Arc<dyn DrmCard>,
    /// Per-card mode-setting state (CRTCs / connectors / encoders /
    /// framebuffers / GEM objects). The ioctl layer takes the spin-
    /// lock for the duration of a single DRM_IOCTL_* dispatch.
    ///
    /// Optional because the registry is also used by drivers that
    /// haven't yet built a `drm::card::Card` (early bring-up). The
    /// DRM ioctl path returns ENOTSUP for those cards.
    pub mode_state: Option<narf_lib::tcb_arena::TcbArc<IrqSafeSpinLock<crate::drm::card::Card>>>,
    /// `drm_dev_unplug`: the device is gone. Its index stays allocated (the
    /// table is indexed by position), but no new open finds it and every
    /// ioctl on an existing open fails with ENODEV.
    pub unplugged: bool,
}

/// Mutable devfs policy applied by udev to one DRM node.
///
/// Not `Copy`: `access_acl` holds the raw `system.posix_acl_access` blob that
/// logind's udev `uaccess` builtin writes via `setxattr("/dev/dri/card<N>", …)`
/// to grant the active session's user rw. It must live on the PER-DEVICE
/// metadata (shared across opens) rather than the per-open `DriCardFile`, so the
/// ACL the worker sets on its O_PATH fd is the same one a later `open()` +
/// permission check reads back. Without a node-owned store the setxattr would
/// land in the generic path-keyed xattr table while `acl_of_file` reads the
/// node's own (empty) xattrs — and card0 would stay EACCES for the greeter.
#[derive(Clone, Debug)]
pub(crate) struct DrmNodeMetadata {
    pub uid: u32,
    pub gid: u32,
    pub perms: u16,
    pub access_acl: Option<narf_lib::tcb_arena::TcbVec<u8>>,
}

fn default_primary_metadata() -> narf_lib::tcb_arena::TcbArc<IrqSafeSpinLock<DrmNodeMetadata>> {
    narf_lib::tcb_arena::TcbArc::new(IrqSafeSpinLock::new(DrmNodeMetadata {
        uid: 0,
        gid: 0,
        perms: 0o600,
        access_acl: None,
    }))
}

fn default_render_metadata() -> narf_lib::tcb_arena::TcbArc<IrqSafeSpinLock<DrmNodeMetadata>> {
    narf_lib::tcb_arena::TcbArc::new(IrqSafeSpinLock::new(DrmNodeMetadata {
        uid: 0,
        gid: 0,
        perms: 0o600,
        access_acl: None,
    }))
}

struct DrmCardMetadata {
    primary: narf_lib::tcb_arena::TcbArc<IrqSafeSpinLock<DrmNodeMetadata>>,
    render: narf_lib::tcb_arena::TcbArc<IrqSafeSpinLock<DrmNodeMetadata>>,
}

struct RegistryState {
    cards: narf_lib::tcb_arena::TcbVec<DrmCardEntry>,
    metadata: narf_lib::tcb_arena::TcbVec<DrmCardMetadata>,
}

impl RegistryState {
    const fn new() -> Self {
        Self {
            cards: narf_lib::tcb_arena::TcbVec::new(),
            metadata: narf_lib::tcb_arena::TcbVec::new(),
        }
    }
}

impl core::fmt::Debug for DrmCardEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DrmCardEntry")
            .field("index", &self.index)
            .field("card_name", &self.card.name())
            .finish_non_exhaustive()
    }
}

static REGISTRY: IrqSafeSpinLock<RegistryState> = IrqSafeSpinLock::new(RegistryState::new());

/// Register a DRM card and return its assigned index.
///
/// The card index is determined by the current registry length
/// (registration order). The mode-setting state is left at `None` —
/// drivers that need ioctl dispatch call `attach_mode_state` after.
///
/// Linux ref: `drm_dev_register` (drivers/gpu/drm/drm_drv.c).
pub fn register_drm_card(card: Arc<dyn DrmCard>) -> u32 {
    // The class population, devfs and the console keep and drop the card.
    narf_memory::debug_assert_shared(&*card);
    let mut g = REGISTRY.lock();
    let index = g.cards.len() as u32;
    g.cards.push(DrmCardEntry {
        index,
        card,
        mode_state: None,
        unplugged: false,
    });
    g.metadata.push(DrmCardMetadata {
        primary: default_primary_metadata(),
        render: default_render_metadata(),
    });
    index
}

/// Register a DRM card with its mode-setting state in one go.
///
/// Callers that have already built a `drm::card::Card` (with CRTCs,
/// connectors, encoders enumerated) pass it here so DRM_IOCTL_*
/// dispatch works against this card from the moment of registration.
pub fn register_drm_card_with_state(
    card: Arc<dyn DrmCard>,
    mode_state: crate::drm::card::Card,
) -> u32 {
    narf_memory::debug_assert_shared(&*card);
    let mut g = REGISTRY.lock();
    let index = g.cards.len() as u32;
    g.cards.push(DrmCardEntry {
        index,
        card,
        mode_state: Some(narf_lib::tcb_arena::TcbArc::new(IrqSafeSpinLock::new(
            mode_state,
        ))),
        unplugged: false,
    });
    g.metadata.push(DrmCardMetadata {
        primary: default_primary_metadata(),
        render: default_render_metadata(),
    });
    index
}

/// Attach (or replace) the mode-setting state for a previously
/// registered card. Returns `true` on success, `false` if `index`
/// is out of range.
pub fn attach_mode_state(index: u32, mode_state: crate::drm::card::Card) -> bool {
    let mut g = REGISTRY.lock();
    if let Some(entry) = g.cards.get_mut(index as usize) {
        entry.mode_state = Some(narf_lib::tcb_arena::TcbArc::new(IrqSafeSpinLock::new(
            mode_state,
        )));
        true
    } else {
        false
    }
}

/// `drm_dev_unplug` for card `index`: hide it from new opens and fail the
/// ioctls of the opens that remain. Returns `false` if `index` is out of
/// range or the card was already unplugged.
pub fn unplug(index: u32) -> bool {
    let mut g = REGISTRY.lock();
    match g.cards.get_mut(index as usize) {
        Some(entry) if !entry.unplugged => {
            entry.unplugged = true;
            true
        }
        _ => false,
    }
}

/// Whether card `index` is registered and has not been unplugged.
pub fn is_present(index: u32) -> bool {
    REGISTRY
        .lock()
        .cards
        .get(index as usize)
        .is_some_and(|entry| !entry.unplugged)
}

/// Whether card `index` is present and has a render minor
/// ([`DrmCard::render_node`]).
pub fn has_render_node(index: u32) -> bool {
    let card = {
        let g = REGISTRY.lock();
        match g.cards.get(index as usize) {
            Some(entry) if !entry.unplugged => entry.card.clone(),
            _ => return false,
        }
    };
    card.render_node()
}

/// Look up the mode-setting state Arc for a card index. Cheap clone
/// of an `Arc`; the caller holds the spin-lock only for the duration
/// of one ioctl dispatch.
pub fn mode_state(
    index: u32,
) -> Option<narf_lib::tcb_arena::TcbArc<IrqSafeSpinLock<crate::drm::card::Card>>> {
    REGISTRY
        .lock()
        .cards
        .get(index as usize)
        .and_then(|e| e.mode_state.clone())
}

/// DRM driver short-name for a registered card. Render-node dispatch uses it
/// to select a driver-private UAPI without treating another card's ioctl
/// number as though it belonged to virtio-gpu.
pub fn driver_name(index: u32) -> Option<&'static str> {
    let g = REGISTRY.lock();
    // Every current driver name is a static literal. Avoid returning a borrow
    // through the registry lock by mapping the known private UAPI names.
    match g.cards.get(index as usize).map(|entry| entry.card.driver()) {
        Some("virtio_gpu") => Some("virtio_gpu"),
        Some("amdgpu") => Some("amdgpu"),
        Some("intel-gpu") => Some("intel-gpu"),
        Some("simpledrm") => Some("simpledrm"),
        _ => None,
    }
}

/// Retain one card instance without holding the registry lock while consulting
/// driver-owned state. Snapshots stay tied to that instance across test resets.
pub fn card(index: u32) -> Option<Arc<dyn DrmCard>> {
    REGISTRY
        .lock()
        .cards
        .get(index as usize)
        .map(|entry| entry.card.clone())
}

/// A registered card's PCI vendor and device id.
pub fn pci_id(index: u32) -> Option<(u16, u16)> {
    REGISTRY
        .lock()
        .cards
        .get(index as usize)
        .map(|entry| (entry.card.vendor_id(), entry.card.device_id()))
}

/// Return the shared metadata for one card's primary or render node.
pub(crate) fn node_metadata(
    index: u32,
    render: bool,
) -> Option<narf_lib::tcb_arena::TcbArc<IrqSafeSpinLock<DrmNodeMetadata>>> {
    REGISTRY.lock().metadata.get(index as usize).map(|entry| {
        if render {
            entry.render.clone()
        } else {
            entry.primary.clone()
        }
    })
}

/// Return a snapshot of all registered cards (clones the Arc pointers;
/// does not clone card state). The lock is held only for the clone.
pub fn cards() -> Vec<Arc<dyn DrmCard>> {
    REGISTRY
        .lock()
        .cards
        .iter()
        .map(|e| e.card.clone())
        .collect()
}

/// Number of registered DRM cards.
pub fn count() -> usize {
    REGISTRY.lock().cards.len()
}

/// Clear the registry. TEST USE ONLY.
#[doc(hidden)]
pub fn __reset_for_test() {
    let mut registry = REGISTRY.lock();
    registry.cards.clear();
    registry.metadata.clear();
}
