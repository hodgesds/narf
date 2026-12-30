// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Copy/grant boundary discipline types (#4165 slices 0/3/4).
//!
//! Every type that crosses frame<->domain gets a named transfer
//! discipline; a type with no discipline does not cross. The four
//! disciplines, from the #4165 target design:
//!
//! - [`TransferDiscipline::Copy`]: small control data. The value is
//!   copied through a frame-owned buffer; neither side dereferences
//!   the other side's pointers. [`CopyIn`] / [`CopyOut`] carry the
//!   value, never a reference.
//! - [`TransferDiscipline::Grant`]: large buffers (DMA rings, packet
//!   buffers, block I/O). Pages are keyed/tagged shared for the
//!   grant's lifetime and revoked on completion/teardown.
//!   [`GrantWindow`] is the descriptor; its generation fences a stale
//!   grant after domain restart ([`GrantWindow::validate`]).
//! - [`TransferDiscipline::SharedRo`]: shared read-mostly structures
//!   (config, capability tables). [`SharedRo`] derefs immutably only;
//!   there is no `DerefMut`, by construction.
//! - [`TransferDiscipline::Forbidden`]: never crosses (controller
//!   state, runqueues, page tables). Declaring it is documentation
//!   that the absence is deliberate, not an oversight.
//!
//! This module is types and policy only. It does not switch hardware
//! rights: that is `DomainPrimitive::enter_domain` (FRAME + domain)
//! and `enter_domain_only` (domain only, FRAME closed), gated by
//! [`FrameCloseGate`]. The pilot dispatch
//! (`narf_scheduler::frame_close`) closes FRAME for one bounded
//! work unit at a time: it runs on a domain-keyed stack, touches a
//! domain-keyed slab grant and copy-typed values, crosses back only
//! through the enumerated [`AbiCrossing`] set, and a deliberate
//! enforcement fault inside it is contained and quarantines the
//! pilot instead of panicking. A flag alone never closes FRAME,
//! and neither does a prerequisite record alone: the trap-table
//! half must also be live-verified
//! ([`frame_close_live_missing_mask`]), and backends that cannot
//! express closure refuse explicitly
//! ([`FrameCloseDecision::BackendCannotClose`]).

use crate::id::DomainId;

/// How a type may cross the frame<->domain boundary.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransferDiscipline {
    /// Copied by value through a frame-owned buffer.
    Copy,
    /// Shared through an explicit, revocable, generation-fenced
    /// grant window.
    Grant,
    /// Shared read-only; no writable alias exists on either side.
    SharedRo,
    /// Never crosses. The declaration records a deliberate refusal.
    Forbidden,
}

/// A type classified for boundary crossing.
///
/// Implementing this trait is the classification act: the implementer
/// states the discipline and, for `Copy`, that the type is small
/// control data (enforced by [`MAX_COPY_BYTES`] at the wrapper).
pub trait BoundaryType: Sized {
    /// The named transfer discipline for this type.
    const DISCIPLINE: TransferDiscipline;
}

/// Marker: this type's discipline is `Copy`. Implemented alongside
/// [`BoundaryType`] by the classifying crate; the wrappers bound on
/// the marker so a grant/shared-ro/forbidden type cannot be copied
/// across by mistake (compile-time, not a runtime check).
pub trait CopyBoundary: BoundaryType + Copy {}

/// Marker: this type's discipline is `SharedRo`.
pub trait SharedRoBoundary: BoundaryType {}

/// Largest payload that may cross by copy. Control data only: an NVMe
/// SQE is 64 bytes, a CQE 16. Anything larger is a grant, so a
/// chatty path cannot silently become a memcpy path.
pub const MAX_COPY_BYTES: usize = 256;

/// A value copied frame -> domain. Carries the value itself; no
/// reference into frame memory crosses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CopyIn<T: CopyBoundary>(T);

/// A value copied domain -> frame. Mirror of [`CopyIn`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CopyOut<T: CopyBoundary>(T);

macro_rules! copy_wrapper {
    ($name:ident) => {
        impl<T: CopyBoundary> $name<T> {
            /// Wrap a value for crossing. Compile-time refusal for a
            /// type whose discipline is not `Copy` or whose size
            /// exceeds [`MAX_COPY_BYTES`].
            pub const fn new(value: T) -> Self {
                // Discipline is enforced by the CopyBoundary bound;
                // size is a const assert (evaluated at compile time
                // in const contexts, and on first call otherwise).
                assert!(
                    core::mem::size_of::<T>() <= MAX_COPY_BYTES,
                    "copy payload exceeds MAX_COPY_BYTES; use a grant"
                );
                Self(value)
            }

            /// The copied value, owned by the receiving side.
            pub const fn into_inner(self) -> T {
                self.0
            }

            /// Borrow the copy (the receiver's own buffer, not the
            /// sender's memory).
            pub const fn get(&self) -> &T {
                &self.0
            }
        }
    };
}
copy_wrapper!(CopyIn);
copy_wrapper!(CopyOut);

/// Rights a grant window confers on the receiving domain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GrantRights {
    /// Domain may read (e.g. a TX buffer the device reads).
    Read,
    /// Domain may write (e.g. an RX buffer).
    Write,
    /// Both (rings: SQ written by host, CQ written by device, both
    /// read by the other side).
    ReadWrite,
}

/// Descriptor for an explicit grant window: pages keyed/tagged
/// shared with `domain` for the grant's lifetime.
///
/// The descriptor is not the mapping; the existing scoped
/// DMA/MMIO/shared-window machinery owns the mapping. This type is
/// the boundary record that says *what* was granted, to whom, with
/// which rights, and under which generation — so revocation and
/// stale-grant refusal have one place to check.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GrantWindow {
    /// Receiving domain.
    pub domain: DomainId,
    /// Grant generation at issue. A domain restart bumps the
    /// generation; a window from an older generation is stale and
    /// must not be replayed.
    pub generation: u64,
    /// Window length in bytes.
    pub len: usize,
    /// Rights conferred.
    pub rights: GrantRights,
}

/// Why a grant window was refused at validation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// Issued under an older generation (domain restarted since).
    StaleGeneration {
        /// Generation the window was issued under.
        issued: u64,
        /// Generation now current.
        current: u64,
    },
    /// Issued to a different domain than the one presenting it.
    WrongDomain {
        /// Domain the window was issued to.
        issued: DomainId,
        /// Domain presenting it.
        presented: DomainId,
    },
    /// Zero-length windows grant nothing and indicate a bug upstream.
    Empty,
    /// A sub-grant asked for rights the parent window does not hold.
    /// Rights only ever narrow across a derivation; widening needs a
    /// fresh grant from the owner, never a derived one.
    RightsEscalation {
        /// Rights the parent window holds.
        held: GrantRights,
        /// Rights the sub-grant requested.
        requested: GrantRights,
    },
    /// A sub-grant range escapes the parent window (or wraps).
    OutOfBounds {
        /// Parent window length in bytes.
        parent_len: usize,
        /// Requested sub-grant offset within the parent.
        offset: usize,
        /// Requested sub-grant length in bytes.
        len: usize,
    },
    /// Two live grants to the same domain overlap with at least one
    /// writable side: the domain could alias frame data through the
    /// second window after the first is revoked.
    Overlap,
}

impl GrantWindow {
    /// Issue a grant descriptor. Refuses an empty window and a grant
    /// to FRAME (frame memory is not granted to itself; that is the
    /// shared-heap hole this programme closes).
    pub const fn issue(
        domain: DomainId,
        generation: u64,
        len: usize,
        rights: GrantRights,
    ) -> Result<Self, GrantError> {
        if len == 0 {
            return Err(GrantError::Empty);
        }
        if domain.raw() == DomainId::FRAME.raw() {
            return Err(GrantError::WrongDomain {
                issued: DomainId::FRAME,
                presented: domain,
            });
        }
        Ok(Self {
            domain,
            generation,
            len,
            rights,
        })
    }

    /// Validate a presented window against the domain presenting it
    /// and the current generation. This is the stale-grant fence:
    /// after a domain restart bumps `current_generation`, every
    /// window issued before it fails here.
    pub const fn validate(
        &self,
        presented_by: DomainId,
        current_generation: u64,
    ) -> Result<(), GrantError> {
        if self.domain.raw() != presented_by.raw() {
            return Err(GrantError::WrongDomain {
                issued: self.domain,
                presented: presented_by,
            });
        }
        if self.generation != current_generation {
            return Err(GrantError::StaleGeneration {
                issued: self.generation,
                current: current_generation,
            });
        }
        Ok(())
    }
}

impl GrantRights {
    /// True when `self` confers read access.
    pub const fn can_read(self) -> bool {
        matches!(self, GrantRights::Read | GrantRights::ReadWrite)
    }

    /// True when `self` confers write access.
    pub const fn can_write(self) -> bool {
        matches!(self, GrantRights::Write | GrantRights::ReadWrite)
    }

    /// True when every right in `other` is already held by `self`:
    /// the monotonicity test a sub-grant derivation must pass.
    pub const fn covers(self, other: GrantRights) -> bool {
        (!other.can_read() || self.can_read()) && (!other.can_write() || self.can_write())
    }
}

impl GrantWindow {
    /// Revalidate a window that may have been hand-built through the
    /// public fields instead of [`GrantWindow::issue`]: the same
    /// refusals `issue` applies (empty, FRAME) plus the presented-by
    /// and generation fence of [`GrantWindow::validate`]. A struct
    /// literal must not become a way around the issue gate.
    pub const fn revalidate(
        &self,
        presented_by: DomainId,
        current_generation: u64,
    ) -> Result<(), GrantError> {
        if self.len == 0 {
            return Err(GrantError::Empty);
        }
        if self.domain.raw() == DomainId::FRAME.raw() {
            return Err(GrantError::WrongDomain {
                issued: DomainId::FRAME,
                presented: self.domain,
            });
        }
        self.validate(presented_by, current_generation)
    }

    /// Derive a sub-grant covering `[offset, offset + len)` of this
    /// window with `rights`. Derivation only narrows: the range must
    /// lie inside the parent (checked arithmetic, no wrap), the
    /// rights must be a subset of the parent's, and the child
    /// inherits domain and generation so a domain restart fences
    /// parent and children together. The child records its own
    /// length; its offset is the caller's mapping record, exactly as
    /// the parent window's base is.
    pub const fn subgrant(
        &self,
        offset: usize,
        len: usize,
        rights: GrantRights,
    ) -> Result<Self, GrantError> {
        if len == 0 {
            return Err(GrantError::Empty);
        }
        if self.domain.raw() == DomainId::FRAME.raw() {
            return Err(GrantError::WrongDomain {
                issued: DomainId::FRAME,
                presented: self.domain,
            });
        }
        match offset.checked_add(len) {
            Some(end) if end <= self.len => {}
            _ => {
                return Err(GrantError::OutOfBounds {
                    parent_len: self.len,
                    offset,
                    len,
                })
            }
        }
        if !self.rights.covers(rights) {
            return Err(GrantError::RightsEscalation {
                held: self.rights,
                requested: rights,
            });
        }
        Ok(Self {
            domain: self.domain,
            generation: self.generation,
            len,
            rights,
        })
    }

    /// Conflict test between two grants whose bases are `self_base`
    /// and `other_base` (the mapping record owns bases; the window
    /// owns domain/length/rights). Grants to different domains, or
    /// under different generations, never conflict here — generation
    /// fencing is [`GrantWindow::validate`]'s job. Two live grants
    /// to the *same* domain whose ranges overlap conflict when
    /// either side is writable: revoking one must not leave the
    /// domain holding a writable alias of the same frame pages.
    /// Read/read overlap is shareable and passes.
    pub const fn conflicts_with(
        &self,
        self_base: u64,
        other: &GrantWindow,
        other_base: u64,
    ) -> Result<(), GrantError> {
        if self.domain.raw() != other.domain.raw() || self.generation != other.generation {
            return Ok(());
        }
        if !self.rights.can_write() && !other.rights.can_write() {
            return Ok(());
        }
        let self_end = self_base.saturating_add(self.len as u64);
        let other_end = other_base.saturating_add(other.len as u64);
        if self_base < other_end && other_base < self_end {
            return Err(GrantError::Overlap);
        }
        Ok(())
    }
}

/// A shared read-only structure. Immutable deref only; there is
/// deliberately no `DerefMut`, so a writable shared structure cannot
/// be expressed with this type — it needs an enumerated exception.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SharedRo<T: SharedRoBoundary>(T);

impl<T: SharedRoBoundary> SharedRo<T> {
    /// Wrap a value as shared read-only. Compile-time refusal unless
    /// the discipline is `SharedRo`.
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Read the shared value.
    pub const fn get(&self) -> &T {
        &self.0
    }
}

impl<T: SharedRoBoundary> core::ops::Deref for SharedRo<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

/// Prerequisites for closing the FRAME key/tag inside a domain
/// (#4165 slice 4). Each field is a mechanism that must exist and
/// be verified, not a plan. Today every field is false for built-in
/// drivers; the gate's refusal list is the remaining work, in order.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FrameClosePrerequisites {
    /// Per-domain slab backing (slice 2): driver heap objects live
    /// on domain-keyed pages, so domain code never needs the shared
    /// FRAME heap. Without this, closing FRAME faults on the first
    /// allocation. The fallback to the shared heap past a driver's
    /// quota has to be off for it too.
    pub per_domain_slab: bool,
    /// Domain-keyed stack: the executing stack is not FRAME key 0.
    /// Without this, closing FRAME faults on the first push/call.
    /// Mechanism landed (`kstack::alloc_in_domain`, domain-declared
    /// stackful tasks allocate one, and the gated entry verifies
    /// the executing stack's key); a given domain sets this only
    /// when its dispatch actually runs on such a stack.
    pub domain_stack: bool,
    /// Every structure the CPU or the entry prefix touches with
    /// the interrupted (closed) rights is tagged `FRAME_TCB`
    /// (key 15) on every alias: IDT, BSP/AP GDT+TSS blocks,
    /// guarded trap stacks, BSP and AP GS blocks (the AP block is
    /// a dedicated page, tagged at bring-up), entry-prefix
    /// statics (CR4 cache, FRAME PML4, NMI GS table), early page
    /// tables and the PT registry. That set is live-verified
    /// ([`frame_close_live_missing_mask`]); any tagging failure
    /// clears the verification and the gate refuses. Structures
    /// the closed work unit never touches (capability tables,
    /// subsystem registries) stay FRAME-keyed and are therefore
    /// *denied* in the closed scope — tagging them `FRAME_TCB`
    /// would make them read-only-readable to the domain, which is
    /// the opposite of closure. Crossings that need them widen
    /// first (see [`AbiCrossing`]).
    pub frame_tcb_tagged: bool,
    /// A trap survives a FRAME-closed scope: trap entry saves domain
    /// rights and switches to FRAME+TCB (plus the interrupted
    /// keys) before Rust runs, IRQ handlers run in their declared
    /// domain scope, the closed rights leave the TCB key
    /// read-only so the CPU can read the IDT/GDT/TSS with the
    /// interrupted rights, and gated entry swaps domain-keyed
    /// IST/rsp0 trap stacks into the TSS before narrowing (the CPU
    /// pushes the trap frame before the stub widens rights).
    /// The delivery paths are exercised by the verification
    /// fixture (`frame_close_verify`, see
    /// `docs/FRAME_CLOSE_VERIFICATION.md`): a fixed IPI (IRQ), a
    /// self-NMI and a deliberate enforcement fault taken with
    /// FRAME closed, plus the #MC IST slot asserted domain-keyed
    /// while closed (#MC itself is not injectable on demand; its
    /// entry is the same paranoid/IST path as NMI). The fixture
    /// runs under QEMU TCG in CI and is the opt-in instrument for
    /// the PKS-silicon run.
    pub trap_entry_switch: bool,
    /// A domain fault quarantines the domain instead of panicking
    /// the kernel, for built-in code: the pilot dispatch arms the
    /// built-in fault guard before narrowing, a `PF_PK` fault
    /// inside resumes at the trampoline (which widens rights
    /// before any FRAME memory is touched), and the dispatch
    /// layer quarantines the domain and refuses later dispatches
    /// until reset.
    pub builtin_fault_containment: bool,
    /// Every frame entry from the domain is one of the enumerated
    /// [`AbiCrossing`] set, each with a stated widening policy
    /// enforced at its dispatch site (KABI guard, workqueue
    /// per-poll scope, IRQ handler scope, trap/syscall entry,
    /// callback return and completion crossings in the pilot
    /// dispatch). No path runs frame code with closed rights
    /// still set.
    pub abi_crossings_enumerated: bool,
    /// Data crossings use copy/grant/shared-ro types (slice 3) for
    /// this domain, so nothing needs a raw frame pointer.
    pub boundary_types_applied: bool,
}

impl FrameClosePrerequisites {
    /// Nothing in place.
    pub const NONE: Self = Self {
        per_domain_slab: false,
        domain_stack: false,
        frame_tcb_tagged: false,
        trap_entry_switch: false,
        builtin_fault_containment: false,
        abi_crossings_enumerated: false,
        boundary_types_applied: false,
    };

    /// Every prerequisite met: the pilot dispatch record. Only a
    /// dispatch that actually runs the shape each field names
    /// (domain stack + slab grant, enumerated crossings, boundary
    /// types, contained faults) may claim it.
    pub const ALL: Self = Self {
        per_domain_slab: true,
        domain_stack: true,
        frame_tcb_tagged: true,
        trap_entry_switch: true,
        builtin_fault_containment: true,
        abi_crossings_enumerated: true,
        boundary_types_applied: true,
    };

    /// Bitmask of missing prerequisites, in field order. Stable for
    /// logs/tests: bit 0 = per_domain_slab, 1 = domain_stack,
    /// 2 = frame_tcb_tagged, 3 = trap_entry_switch,
    /// 4 = builtin_fault_containment, 5 = abi_crossings_enumerated,
    /// 6 = boundary_types_applied.
    pub const fn missing_mask(&self) -> u32 {
        let mut mask = 0u32;
        if !self.per_domain_slab {
            mask |= 1 << 0;
        }
        if !self.domain_stack {
            mask |= 1 << 1;
        }
        if !self.frame_tcb_tagged {
            mask |= 1 << 2;
        }
        if !self.trap_entry_switch {
            mask |= 1 << 3;
        }
        if !self.builtin_fault_containment {
            mask |= 1 << 4;
        }
        if !self.abi_crossings_enumerated {
            mask |= 1 << 5;
        }
        if !self.boundary_types_applied {
            mask |= 1 << 6;
        }
        mask
    }

    /// True only when every prerequisite holds.
    pub const fn all_met(&self) -> bool {
        self.missing_mask() == 0
    }
}

/// The FRAME-close gate: a boot/operator flag plus the prerequisite
/// record. Both must pass; the flag alone never closes FRAME.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrameCloseGate {
    /// Operator opt-in (boot flag). Off by default.
    pub enabled: bool,
    /// Verified prerequisites for the pilot domain.
    pub prerequisites: FrameClosePrerequisites,
}

/// Gate verdict for one domain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FrameCloseDecision {
    /// Flag off: ordinary FRAME+domain scope, behaviour unchanged.
    Disabled,
    /// Flag on but prerequisites missing: ordinary scope, and the
    /// caller must log `missing_mask` rather than claim closure.
    Refused {
        /// [`FrameClosePrerequisites::missing_mask`] at refusal.
        missing_mask: u32,
    },
    /// Flag on and every prerequisite met: FRAME may be closed for
    /// this domain (`enter_domain_only`).
    Close,
    /// Gate said `Close` but the live backend cannot express
    /// closure (PCID shared FRAME slots, MTE untagged FRAME, or no
    /// backend active). Ordinary scope; never claim closure.
    BackendCannotClose,
}

/// Live-verified half of the FRAME-close prerequisites, as a
/// [`FrameClosePrerequisites::missing_mask`]-shaped bitmask.
///
/// The prerequisite record is caller-asserted; for the two bits
/// the kernel can check itself it must not be trusted alone.
/// Frame records bit 2 (`frame_tcb_tagged`) and bit 3
/// (`trap_entry_switch`) here only after every trap-table range
/// actually tagged `FRAME_TCB` on every alias *and* the
/// domain trap-stack swap hooks are installed; any tagging
/// failure (BSP or a later AP, including an AP GS block that
/// could not be placed on a dedicated tagged page) clears them
/// again. Verified here means exactly that trap-entry set; the
/// other five prerequisites are the dispatch's own record, and
/// PKS hardware behaviour is the verification fixture's verdict,
/// not this bit's. `BuiltinDomainScope::enter_gated` refuses a
/// `Close` verdict while [`frame_close_live_missing_mask`] is
/// non-zero, so a false record cannot close FRAME on an
/// untagged IDT/GDT/TSS.
static FRAME_CLOSE_LIVE_VERIFIED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Record live-verified prerequisite bits (frame boot / AP
/// bring-up only; see [`FRAME_CLOSE_LIVE_VERIFIED`]).
pub fn record_frame_close_live_verified(mask: u32) {
    FRAME_CLOSE_LIVE_VERIFIED.fetch_or(mask, core::sync::atomic::Ordering::AcqRel);
}

/// Clear live-verified prerequisite bits after a tagging failure:
/// the gate must fail closed again, not keep a stale verification.
pub fn clear_frame_close_live_verified(mask: u32) {
    FRAME_CLOSE_LIVE_VERIFIED.fetch_and(!mask, core::sync::atomic::Ordering::AcqRel);
}

/// Whether the trap-entry set is live-verified TCB-tagged:
/// the census-backed `frame_tcb_tagged` verdict. True only
/// after frame tagged every trap-table range `FRAME_TCB` on
/// every alias and recorded it (x86_64 frame confinement);
/// false on aarch64 (FRAME is the untagged domain by design),
/// with confinement off, and after any tagging failure clears
/// the verification. Callers must read this, not assert the
/// prerequisite record.
pub fn frame_tcb_tagged() -> bool {
    FRAME_CLOSE_LIVE_VERIFIED.load(core::sync::atomic::Ordering::Acquire) & (1 << 2) != 0
}

/// Bits 2 and 3 of the prerequisite mask that are not
/// live-verified. Zero only once frame has recorded both.
pub fn frame_close_live_missing_mask() -> u32 {
    const LIVE_BITS: u32 = (1 << 2) | (1 << 3);
    LIVE_BITS & !FRAME_CLOSE_LIVE_VERIFIED.load(core::sync::atomic::Ordering::Acquire)
}

impl FrameCloseGate {
    /// Gate with the flag off and no prerequisites: the default.
    pub const OFF: Self = Self {
        enabled: false,
        prerequisites: FrameClosePrerequisites::NONE,
    };

    /// Decide for `domain`. FRAME itself is never "closed" (it is
    /// the frame); a FRAME request is `Disabled`, not `Close`.
    pub const fn decide(&self, domain: DomainId) -> FrameCloseDecision {
        if !self.enabled || domain.raw() == DomainId::FRAME.raw() {
            return FrameCloseDecision::Disabled;
        }
        if self.prerequisites.all_met() {
            FrameCloseDecision::Close
        } else {
            FrameCloseDecision::Refused {
                missing_mask: self.prerequisites.missing_mask(),
            }
        }
    }
}

/// Dedicated per-NIC grant/DMA pool (#4165, Daniel 2026-12-16:
/// "dedicated memory high performance NICs include grant/DMA
/// pools").
///
/// A high-performance NIC does not grant/revoke per packet and does
/// not copy payloads across the boundary. At probe, one dedicated
/// pool is allocated for that NIC alone — RX slots, TX slots and
/// the descriptor rings — keyed/tagged to the NIC's domain and
/// granted for the device's lifetime. Per packet, only slot
/// *ownership* cycles (device -> domain -> frame stack -> domain
/// -> device) through ring indices inside the already-granted
/// pages: no key switch, no copy, no grant/revoke on the datapath.
/// The frame stack receives a slot handle ([`NicPoolSlot`]), never
/// a domain heap pointer, and returns it by index.
///
/// Dedicated means dedicated: one pool, one NIC, one domain. A
/// pool shared between NICs (or with another subsystem) would put
/// two devices' DMA in one protection domain and void the
/// isolation the grant exists for. Teardown revokes the whole
/// pool and bumps the generation, fencing every outstanding slot
/// handle at once.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NicGrantPool {
    /// The NIC's domain; the pool pages are keyed/tagged to it.
    pub domain: DomainId,
    /// Pool generation at probe. Teardown/restart bumps it.
    pub generation: u64,
    /// RX slots (device writes, domain/frame reads).
    pub rx_slots: u32,
    /// TX slots (frame/domain writes, device reads).
    pub tx_slots: u32,
    /// Bytes per slot (MTU-sized, page-rounded by the allocator).
    pub slot_bytes: u32,
}

impl NicGrantPool {
    /// Describe a dedicated pool at probe. Refuses FRAME (a pool in
    /// FRAME is the shared-heap hole), an empty direction, and a
    /// zero slot size.
    pub const fn new(
        domain: DomainId,
        generation: u64,
        rx_slots: u32,
        tx_slots: u32,
        slot_bytes: u32,
    ) -> Result<Self, GrantError> {
        if domain.raw() == DomainId::FRAME.raw() {
            return Err(GrantError::WrongDomain {
                issued: DomainId::FRAME,
                presented: domain,
            });
        }
        if rx_slots == 0 || tx_slots == 0 || slot_bytes == 0 {
            return Err(GrantError::Empty);
        }
        Ok(Self {
            domain,
            generation,
            rx_slots,
            tx_slots,
            slot_bytes,
        })
    }

    /// Total pool bytes (RX + TX slots; rings are a separate
    /// long-lived grant, as with NVMe SQ/CQ).
    pub const fn total_bytes(&self) -> u64 {
        (self.rx_slots as u64 + self.tx_slots as u64) * self.slot_bytes as u64
    }

    /// The grant descriptor for the whole pool: one grant, issued
    /// at probe, revoked at teardown. Per-packet grants do not
    /// exist in this design.
    pub const fn grant(&self) -> Result<GrantWindow, GrantError> {
        GrantWindow::issue(
            self.domain,
            self.generation,
            self.total_bytes() as usize,
            GrantRights::ReadWrite,
        )
    }

    /// Validate a slot handle presented back to the pool (TX
    /// submission, RX refill): right pool generation, index in
    /// range for its direction. A handle from before a restart
    /// fails the generation fence instead of aliasing a new slot.
    pub const fn validate_slot(&self, slot: NicPoolSlot) -> Result<(), GrantError> {
        if slot.generation != self.generation {
            return Err(GrantError::StaleGeneration {
                issued: slot.generation,
                current: self.generation,
            });
        }
        let limit = match slot.direction {
            NicDirection::Rx => self.rx_slots,
            NicDirection::Tx => self.tx_slots,
        };
        if slot.index >= limit {
            return Err(GrantError::Empty);
        }
        Ok(())
    }

    /// Revalidate a pool that may have been hand-built through the
    /// public fields: the same refusals [`NicGrantPool::new`]
    /// applies, plus a total-size overflow check so a forged slot
    /// count cannot wrap `total_bytes` into a small grant.
    pub const fn revalidate(&self) -> Result<(), GrantError> {
        if self.domain.raw() == DomainId::FRAME.raw() {
            return Err(GrantError::WrongDomain {
                issued: DomainId::FRAME,
                presented: self.domain,
            });
        }
        if self.rx_slots == 0 || self.tx_slots == 0 || self.slot_bytes == 0 {
            return Err(GrantError::Empty);
        }
        let slots = self.rx_slots as u64 + self.tx_slots as u64;
        if slots.checked_mul(self.slot_bytes as u64).is_none()
            || self.total_bytes() > usize::MAX as u64
        {
            return Err(GrantError::OutOfBounds {
                parent_len: usize::MAX,
                offset: 0,
                len: usize::MAX,
            });
        }
        Ok(())
    }
}

/// Direction of a NIC pool slot.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NicDirection {
    /// Device -> host.
    Rx,
    /// Host -> device.
    Tx,
}

/// Handle to one slot in a [`NicGrantPool`]: index + generation,
/// never a pointer. Ownership cycles by passing the handle (or
/// just the ring index) between device, domain and frame stack
/// inside the pre-granted pool pages.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NicPoolSlot {
    /// RX or TX ring.
    pub direction: NicDirection,
    /// Slot index within that ring.
    pub index: u32,
    /// Pool generation the slot was checked out under.
    pub generation: u64,
}

/// Rights a crossing installs while frame-side code runs, before
/// re-narrowing to the interrupted/declared scope on return.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CrossingRights {
    /// FRAME + TCB + the crossing domain (KABI export body, IRQ
    /// handler declared in the domain, callback return, pilot
    /// completion): frame code runs, the domain's own stack/slab
    /// stay reachable, every other domain stays denied.
    FrameTcbDomain,
    /// FRAME + TCB only (trap prologue before handler dispatch,
    /// syscall entry, `kernel_switch`): neutral frame context, no
    /// domain reachable until a declared scope is entered.
    NeutralFrame,
    /// FRAME + TCB + every key the interrupted context could
    /// already access (trap entry proper): the handler prologue
    /// is never narrower than the context it interrupted, and
    /// keys that context was denied stay denied.
    TrapUnion,
    /// The declared domain scope itself (workqueue dispatch,
    /// pilot work unit): domain code, FRAME open for ordinary
    /// built-in work and closed only through the gated entry.
    DeclaredDomain,
}

/// The enumerated ABI crossings between a domain and the frame.
/// This is the complete set a FRAME-closed dispatch may use; a
/// frame entry that is not one of these does not run with closed
/// rights set, because the only ways out of a closed scope are
/// the dispatch return, a trap, and these guards. Each variant's
/// enforcement site is named in [`ABI_CROSSINGS`]; every site
/// records the crossing ([`record_abi_crossing`]) so the set is
/// auditable at runtime, not just in prose.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AbiCrossing {
    /// Module/built-in call into a `kernel_abi!` export.
    KabiCall,
    /// Frame code invoking a callback the domain registered, and
    /// the callback's return into frame code.
    CallbackReturn,
    /// Workqueue worker dispatching declared-domain work.
    WorkqueueDispatch,
    /// IRQ handler dispatch in its declared domain.
    IrqHandler,
    /// Trap entry (IRQ/NMI/#MC/#DB/fault) widening before Rust.
    TrapEntry,
    /// Syscall entry neutralising to FRAME+TCB.
    SyscallEntry,
    /// Context switch neutralising to FRAME+TCB.
    KernelSwitch,
    /// Pilot dispatch entering the gated (possibly closed) scope.
    PilotDispatch,
    /// Pilot completion returning a copy-typed result to frame.
    PilotCompletion,
    /// Contained-fault recovery widening before quarantine.
    FaultRecovery,
}

impl AbiCrossing {
    /// Stable index for the counter table, in declaration order.
    pub const fn index(self) -> usize {
        self as usize
    }
    /// Rights installed for the frame-side half of this crossing.
    pub const fn rights(self) -> CrossingRights {
        match self {
            AbiCrossing::KabiCall
            | AbiCrossing::CallbackReturn
            | AbiCrossing::IrqHandler
            | AbiCrossing::PilotCompletion
            | AbiCrossing::FaultRecovery => CrossingRights::FrameTcbDomain,
            AbiCrossing::SyscallEntry | AbiCrossing::KernelSwitch => CrossingRights::NeutralFrame,
            AbiCrossing::TrapEntry => CrossingRights::TrapUnion,
            AbiCrossing::WorkqueueDispatch | AbiCrossing::PilotDispatch => {
                CrossingRights::DeclaredDomain
            }
        }
    }
}

/// One enumerated crossing: what it is, where it is enforced, and
/// the rights policy the enforcement installs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AbiCrossingPolicy {
    /// The crossing.
    pub crossing: AbiCrossing,
    /// Enforcement site (the guard/dispatch that widens and
    /// re-narrows; a crossing with no site does not exist).
    pub enforced_at: &'static str,
    /// True when the crossing may be taken from a FRAME-closed
    /// scope. All enumerated crossings may: that is what makes
    /// the set complete for the pilot.
    pub from_closed_scope: bool,
}

/// The complete enumerated crossing set for FRAME-closed dispatch.
pub const ABI_CROSSINGS: &[AbiCrossingPolicy] = &[
    AbiCrossingPolicy {
        crossing: AbiCrossing::KabiCall,
        enforced_at: "modules::kabi::KabiCrossing (widen on entry, re-narrow on drop)",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::CallbackReturn,
        enforced_at: "scheduler::frame_close::cross_callback_return",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::WorkqueueDispatch,
        enforced_at: "scheduler::workqueue process_one/Tracked per-poll BuiltinDomainScope",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::IrqHandler,
        enforced_at: "interrupts::dispatch with_irq_scope (declared handler domain)",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::TrapEntry,
        enforced_at: "frame trap_entry.S common_trap/paranoid_trap PKRS union widen",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::SyscallEntry,
        enforced_at: "frame syscall entry neutral FRAME+TCB",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::KernelSwitch,
        enforced_at: "arch kernel_switch neutral FRAME+TCB save/restore",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::PilotDispatch,
        enforced_at: "scheduler::frame_close::dispatch_pilot (enter_gated)",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::PilotCompletion,
        enforced_at: "scheduler::frame_close::dispatch_pilot completion copy-out",
        from_closed_scope: true,
    },
    AbiCrossingPolicy {
        crossing: AbiCrossing::FaultRecovery,
        enforced_at: "arch domain_fault builtin trampoline widen + quarantine",
        from_closed_scope: true,
    },
];

static ABI_CROSSING_COUNTS: [core::sync::atomic::AtomicU64; 10] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 10];

/// Record one taken crossing. Called by every enforcement site;
/// the counters are the runtime audit that the enumerated set is
/// the set actually taken.
pub fn record_abi_crossing(crossing: AbiCrossing) {
    ABI_CROSSING_COUNTS[crossing.index()].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// Crossings of this kind taken since boot.
pub fn abi_crossing_count(crossing: AbiCrossing) -> u64 {
    ABI_CROSSING_COUNTS[crossing.index()].load(core::sync::atomic::Ordering::Relaxed)
}

/// Which hardware backend would express FRAME closure, and the
/// enforced refusal when it cannot. PCID clones share the FRAME
/// slots into every domain clone, so there is no rights value
/// that denies FRAME while keeping the domain; MTE has no per-key
/// rights register and FRAME is the untagged domain, so a rights
/// flip cannot deny it either. Both refuse explicitly — the
/// dispatch runs in the ordinary FRAME+domain scope and reports
/// [`FrameCloseDecision::BackendCannotClose`], never a silent
/// FRAME-open scope claiming closure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClosureBackend {
    /// PKS live: closure is a PKRS value (`pkrs_for_frame_closed`).
    Pks,
    /// PCID fallback (no PKS silicon): closure refused.
    Pcid,
    /// MTE (aarch64): closure refused.
    Mte,
    /// No backend active: closure refused.
    Inactive,
}

impl ClosureBackend {
    /// True only for the backend that can express closure.
    pub const fn can_close(self) -> bool {
        matches!(self, ClosureBackend::Pks)
    }
    /// Apply the backend to a gate verdict: a `Close` the backend
    /// cannot express becomes the explicit refusal; every other
    /// verdict passes through unchanged.
    pub const fn apply(self, decision: FrameCloseDecision) -> FrameCloseDecision {
        match decision {
            FrameCloseDecision::Close if !self.can_close() => {
                FrameCloseDecision::BackendCannotClose
            }
            other => other,
        }
    }
}

// ── Boundary types beyond the NVMe pilot ─────────────────────
//
// One classified crossing type per audited family in
// `CHATTY_CROSSINGS`, so `boundary_types_applied` is not an
// NVMe-only claim. The shapes mirror the census: descriptors and
// control structs cross by copy, buffers and rings by grant,
// published config shared-ro, submission internals forbidden.

macro_rules! copy_boundary_type {
    ($(#[$meta:meta])* $name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            $(pub $field: $ty,)*
        }
        impl BoundaryType for $name {
            const DISCIPLINE: TransferDiscipline = TransferDiscipline::Copy;
        }
        impl CopyBoundary for $name {}
    };
}

copy_boundary_type! {
    /// NIC TX/RX descriptor as copied into/out of the pool grant.
    NetDescriptor { slot: u32, len: u32, flags: u32, generation: u64 }
}
copy_boundary_type! {
    /// Wifi firmware command header (payload is a grant).
    WifiCommand { cmd: u32, len: u32, cookie: u64 }
}
copy_boundary_type! {
    /// Input/HID interrupt report.
    InputReport { report_id: u8, len: u8, buttons: u16, x: i32, y: i32 }
}
copy_boundary_type! {
    /// Sound period position/completion update.
    SoundPeriod { period: u32, frames: u32, timestamp_ns: u64 }
}
copy_boundary_type! {
    /// Block request header (data side is a grant).
    BlockRequest { op: u32, lba: u64, sectors: u32, tag: u32 }
}
copy_boundary_type! {
    /// USB transfer descriptor (buffer is a grant).
    UsbTransfer { endpoint: u8, len: u32, cookie: u64 }
}

/// GPU command submission state: forbidden to cross as-is. The
/// classification records the refusal; a GPU domain closes FRAME
/// only behind a submission design that replaces this crossing,
/// not by copying BO pointers across.
#[derive(Debug)]
pub struct GpuSubmissionState;
impl BoundaryType for GpuSubmissionState {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::Forbidden;
}

/// Published per-device configuration shared read-only with the
/// owning domain (the NVMe `NvmeSharedConfig` shape, generalised).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SharedDeviceConfig {
    /// Domain that owns the device.
    pub domain: DomainId,
    /// Config generation; a republish bumps it.
    pub generation: u64,
    /// Queue depth granted to the domain.
    pub queue_depth: u32,
}
impl BoundaryType for SharedDeviceConfig {
    const DISCIPLINE: TransferDiscipline = TransferDiscipline::SharedRo;
}
impl SharedRoBoundary for SharedDeviceConfig {}

/// One row of the chatty-interface crossing census (#4165 slice 0).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Crossing {
    /// Interface family.
    pub interface: &'static str,
    /// The crossing itself.
    pub crossing: &'static str,
    /// Crossings per unit of work, as audited (text, because the
    /// unit differs per interface: per frame, per command, ...).
    pub per_unit: &'static str,
    /// Proposed discipline under the target model.
    pub discipline: TransferDiscipline,
    /// True if the model as audited forces a key switch per item —
    /// the failure mode. Such rows need redesign or an enumerated
    /// exception; none of the audited fast paths do, provided rings
    /// live in grant windows.
    pub switch_per_item: bool,
}

/// Slice-0 census of chatty interfaces. Audited against the tree at
/// the #4165 pilot: rings are already DMA-coherent allocations
/// (`alloc_coherent`, hardcoded `DRIVER_0` in most drivers — the
/// label must become the owning domain before it reads as
/// isolation), submission/completion are ring writes + doorbell,
/// and control paths are small structs. The per-item cost under the
/// target model is therefore ring access in a grant window, not a
/// key switch, *provided* the ring pages are granted to the owning
/// domain and the frame side copies descriptors in/out instead of
/// dereferencing domain heap pointers. Full table with evidence:
/// `docs/BOUNDARY_DISCIPLINE.md`.
pub const CHATTY_CROSSINGS: &[Crossing] = &[
    Crossing {
        interface: "wifi",
        crossing: "TX submission (descriptor ring + doorbell)",
        per_unit: "1 ring write/frame, batched",
        discipline: TransferDiscipline::Grant,
        switch_per_item: false,
    },
    Crossing {
        interface: "wifi",
        crossing: "RX refill/completion ring",
        per_unit: "1 ring entry/frame, batched",
        discipline: TransferDiscipline::Grant,
        switch_per_item: false,
    },
    Crossing {
        interface: "wifi",
        crossing: "firmware command channel",
        per_unit: "1 cmd/control op",
        discipline: TransferDiscipline::Copy,
        switch_per_item: false,
    },
    Crossing {
        interface: "wifi",
        crossing: "scan/roam control",
        per_unit: "1 struct/control op",
        discipline: TransferDiscipline::Copy,
        switch_per_item: false,
    },
    Crossing {
        interface: "nvme",
        crossing: "SQ entry write + doorbell",
        per_unit: "1 SQE (64B)/command, batched by queue depth",
        discipline: TransferDiscipline::Copy,
        switch_per_item: false,
    },
    Crossing {
        interface: "nvme",
        crossing: "CQ poll / MSI-X reap",
        per_unit: "1 CQE (16B)/command; poll loop must not switch",
        discipline: TransferDiscipline::Copy,
        switch_per_item: false,
    },
    Crossing {
        interface: "nvme",
        crossing: "data buffer (PRP/SGL)",
        per_unit: "1 grant/command, revoked at completion",
        discipline: TransferDiscipline::Grant,
        switch_per_item: false,
    },
    Crossing {
        interface: "nvme",
        crossing: "admin passthrough ioctl",
        per_unit: "1 cmd struct + 1 data grant/ioctl",
        discipline: TransferDiscipline::Copy,
        switch_per_item: false,
    },
    Crossing {
        interface: "nic",
        crossing: "dedicated per-NIC grant/DMA pool (RX+TX slots, probe-time grant)",
        per_unit: "1 grant/device lifetime; per packet only slot ownership cycles in-ring",
        discipline: TransferDiscipline::Grant,
        switch_per_item: false,
    },
    Crossing {
        interface: "nic",
        crossing: "RX/TX descriptor rings in pool grant",
        per_unit: "1 descriptor/packet, batched; no copy, no switch",
        discipline: TransferDiscipline::Grant,
        switch_per_item: false,
    },
    Crossing {
        interface: "net",
        crossing: "skb-equivalent ownership transfer TX/RX",
        per_unit: "1 buffer grant/packet, napi-batched",
        discipline: TransferDiscipline::Grant,
        switch_per_item: false,
    },
    Crossing {
        interface: "net",
        crossing: "GRO/GSO segment buffers",
        per_unit: "1 grant/aggregate",
        discipline: TransferDiscipline::Grant,
        switch_per_item: false,
    },
    Crossing {
        interface: "input/usb",
        crossing: "interrupt transfer / HID report",
        per_unit: "1 small report/transfer",
        discipline: TransferDiscipline::Copy,
        switch_per_item: false,
    },
    Crossing {
        interface: "sound",
        crossing: "period DMA buffer",
        per_unit: "1 grant/period, long-lived",
        discipline: TransferDiscipline::Grant,
        switch_per_item: false,
    },
    Crossing {
        interface: "sound",
        crossing: "period interrupt / position update",
        per_unit: "1 small struct/period",
        discipline: TransferDiscipline::Copy,
        switch_per_item: false,
    },
    Crossing {
        interface: "kabi",
        crossing: "exported symbol call (module -> frame)",
        per_unit: "1 crossing/call; allocation-owning exports listed in doc",
        discipline: TransferDiscipline::Forbidden,
        switch_per_item: true,
    },
    Crossing {
        interface: "gpu",
        crossing: "command submission / BO mapping",
        per_unit: "out of scope for first slices; boundary debt recorded",
        discipline: TransferDiscipline::Forbidden,
        switch_per_item: true,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    struct Ctrl(u64);
    impl BoundaryType for Ctrl {
        const DISCIPLINE: TransferDiscipline = TransferDiscipline::Copy;
    }
    impl CopyBoundary for Ctrl {}

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    struct Cfg(u32);
    impl BoundaryType for Cfg {
        const DISCIPLINE: TransferDiscipline = TransferDiscipline::SharedRo;
    }
    impl SharedRoBoundary for Cfg {}

    #[test]
    fn copy_wrappers_carry_values() {
        assert_eq!(CopyIn::new(Ctrl(7)).into_inner(), Ctrl(7));
        assert_eq!(*CopyOut::new(Ctrl(9)).get(), Ctrl(9));
    }

    #[test]
    fn shared_ro_reads() {
        let s = SharedRo::new(Cfg(3));
        assert_eq!(s.get().0, 3);
    }

    #[test]
    fn grant_generation_fences_stale() {
        let g =
            GrantWindow::issue(DomainId::DRIVER_1, 4, 4096, GrantRights::ReadWrite).expect("issue");
        assert_eq!(g.validate(DomainId::DRIVER_1, 4), Ok(()));
        assert_eq!(
            g.validate(DomainId::DRIVER_1, 5),
            Err(GrantError::StaleGeneration {
                issued: 4,
                current: 5
            })
        );
        assert!(matches!(
            g.validate(DomainId::DRIVER_0, 4),
            Err(GrantError::WrongDomain { .. })
        ));
        assert_eq!(
            GrantWindow::issue(DomainId::DRIVER_1, 0, 0, GrantRights::Read),
            Err(GrantError::Empty)
        );
        assert!(GrantWindow::issue(DomainId::FRAME, 0, 4096, GrantRights::Read).is_err());
    }

    #[test]
    fn frame_close_gate_refuses_until_prerequisites_met() {
        // Flag off: disabled regardless.
        assert_eq!(
            FrameCloseGate::OFF.decide(DomainId::DRIVER_1),
            FrameCloseDecision::Disabled
        );
        // Flag on, nothing in place: refused, every bit missing.
        let gate = FrameCloseGate {
            enabled: true,
            prerequisites: FrameClosePrerequisites::NONE,
        };
        assert_eq!(
            gate.decide(DomainId::DRIVER_1),
            FrameCloseDecision::Refused {
                missing_mask: 0b111_1111
            }
        );
        // FRAME itself never closes.
        assert_eq!(gate.decide(DomainId::FRAME), FrameCloseDecision::Disabled);
        // All met + flag on: close.
        let ready = FrameCloseGate {
            enabled: true,
            prerequisites: FrameClosePrerequisites {
                per_domain_slab: true,
                domain_stack: true,
                frame_tcb_tagged: true,
                trap_entry_switch: true,
                builtin_fault_containment: true,
                abi_crossings_enumerated: true,
                boundary_types_applied: true,
            },
        };
        assert_eq!(ready.decide(DomainId::DRIVER_1), FrameCloseDecision::Close);
        // All met but flag off: still disabled.
        let off = FrameCloseGate {
            enabled: false,
            ..ready
        };
        assert_eq!(off.decide(DomainId::DRIVER_1), FrameCloseDecision::Disabled);
    }

    #[test]
    fn frame_close_live_verification_fails_closed() {
        // Whatever boot recorded, clearing both live bits must
        // report both missing, recording must clear the report,
        // and a later failure must re-arm the refusal. Restore
        // the prior state so the test leaves no trace.
        let prior = frame_close_live_missing_mask();
        clear_frame_close_live_verified((1 << 2) | (1 << 3));
        assert_eq!(frame_close_live_missing_mask(), (1 << 2) | (1 << 3));
        record_frame_close_live_verified(1 << 2);
        assert_eq!(frame_close_live_missing_mask(), 1 << 3);
        record_frame_close_live_verified(1 << 3);
        assert_eq!(frame_close_live_missing_mask(), 0);
        clear_frame_close_live_verified((1 << 2) | (1 << 3));
        assert_eq!(frame_close_live_missing_mask(), (1 << 2) | (1 << 3));
        record_frame_close_live_verified(((1 << 2) | (1 << 3)) & !prior);
        assert_eq!(frame_close_live_missing_mask(), prior);
    }

    #[test]
    fn nic_pool_is_dedicated_and_generation_fenced() {
        let pool = NicGrantPool::new(DomainId::DRIVER_0, 3, 512, 512, 2048).expect("pool");
        assert_eq!(pool.total_bytes(), 1024 * 2048);
        let grant = pool.grant().expect("pool grant");
        assert_eq!(grant.validate(DomainId::DRIVER_0, 3), Ok(()));
        let slot = NicPoolSlot {
            direction: NicDirection::Rx,
            index: 511,
            generation: 3,
        };
        assert_eq!(pool.validate_slot(slot), Ok(()));
        // Stale handle after restart, out-of-range index, FRAME pool.
        assert!(pool
            .validate_slot(NicPoolSlot {
                generation: 2,
                ..slot
            })
            .is_err());
        assert!(pool
            .validate_slot(NicPoolSlot { index: 512, ..slot })
            .is_err());
        assert!(NicGrantPool::new(DomainId::FRAME, 0, 1, 1, 2048).is_err());
        assert!(NicGrantPool::new(DomainId::DRIVER_0, 0, 0, 1, 2048).is_err());
    }

    #[test]
    fn grant_algebra_only_narrows() {
        let parent =
            GrantWindow::issue(DomainId::DRIVER_1, 7, 8192, GrantRights::ReadWrite).unwrap();
        let child = parent.subgrant(4096, 4096, GrantRights::Read).unwrap();
        assert_eq!(child.len, 4096);
        assert_eq!(child.validate(DomainId::DRIVER_1, 7), Ok(()));
        // Rights escalation from a read-only parent refuses.
        let ro = parent.subgrant(0, 4096, GrantRights::Read).unwrap();
        assert_eq!(
            ro.subgrant(0, 1024, GrantRights::Write),
            Err(GrantError::RightsEscalation {
                held: GrantRights::Read,
                requested: GrantRights::Write,
            })
        );
        // Range escape and wrap refuse; empty refuses.
        assert!(matches!(
            parent.subgrant(4096, 4097, GrantRights::Read),
            Err(GrantError::OutOfBounds { .. })
        ));
        assert!(matches!(
            parent.subgrant(usize::MAX - 8, 64, GrantRights::Read),
            Err(GrantError::OutOfBounds { .. })
        ));
        assert_eq!(
            parent.subgrant(0, 0, GrantRights::Read),
            Err(GrantError::Empty)
        );
    }

    #[test]
    fn hand_built_grants_revalidate() {
        let forged = GrantWindow {
            domain: DomainId::FRAME,
            generation: 1,
            len: 4096,
            rights: GrantRights::ReadWrite,
        };
        assert!(forged.revalidate(DomainId::FRAME, 1).is_err());
        let empty = GrantWindow { len: 0, ..forged };
        let empty = GrantWindow {
            domain: DomainId::DRIVER_0,
            ..empty
        };
        assert_eq!(
            empty.revalidate(DomainId::DRIVER_0, 1),
            Err(GrantError::Empty)
        );
        let pool = NicGrantPool {
            domain: DomainId::DRIVER_0,
            generation: 1,
            rx_slots: u32::MAX,
            tx_slots: u32::MAX,
            slot_bytes: u32::MAX,
        };
        assert!(pool.revalidate().is_err());
        assert_eq!(
            NicGrantPool::new(DomainId::DRIVER_0, 1, 64, 64, 2048)
                .unwrap()
                .revalidate(),
            Ok(())
        );
    }

    #[test]
    fn overlapping_writable_grants_conflict() {
        let a = GrantWindow::issue(DomainId::DRIVER_0, 2, 4096, GrantRights::ReadWrite).unwrap();
        let b = GrantWindow::issue(DomainId::DRIVER_0, 2, 4096, GrantRights::Read).unwrap();
        // Writable overlap to the same domain/generation conflicts.
        assert_eq!(
            a.conflicts_with(0x1_0000, &b, 0x1_0800),
            Err(GrantError::Overlap)
        );
        // Disjoint, read/read, other-domain and stale-generation pass.
        assert_eq!(a.conflicts_with(0x1_0000, &b, 0x2_0000), Ok(()));
        let ro = GrantWindow::issue(DomainId::DRIVER_0, 2, 4096, GrantRights::Read).unwrap();
        assert_eq!(ro.conflicts_with(0x1_0000, &b, 0x1_0000), Ok(()));
        let other =
            GrantWindow::issue(DomainId::DRIVER_1, 2, 4096, GrantRights::ReadWrite).unwrap();
        assert_eq!(a.conflicts_with(0x1_0000, &other, 0x1_0000), Ok(()));
        let stale =
            GrantWindow::issue(DomainId::DRIVER_0, 1, 4096, GrantRights::ReadWrite).unwrap();
        assert_eq!(a.conflicts_with(0x1_0000, &stale, 0x1_0000), Ok(()));
    }

    #[test]
    fn abi_crossings_are_enumerated_complete_and_counted() {
        // Every variant has exactly one policy row, every row may
        // be taken from a closed scope, and recording counts.
        assert_eq!(ABI_CROSSINGS.len(), 10);
        for (i, row) in ABI_CROSSINGS.iter().enumerate() {
            assert_eq!(row.crossing.index(), i);
            assert!(row.from_closed_scope, "{:?}", row.crossing);
            assert!(!row.enforced_at.is_empty());
        }
        let before = abi_crossing_count(AbiCrossing::PilotDispatch);
        record_abi_crossing(AbiCrossing::PilotDispatch);
        assert_eq!(abi_crossing_count(AbiCrossing::PilotDispatch), before + 1);
        assert_eq!(
            AbiCrossing::KabiCall.rights(),
            CrossingRights::FrameTcbDomain
        );
        assert_eq!(AbiCrossing::TrapEntry.rights(), CrossingRights::TrapUnion);
    }

    #[test]
    fn backend_refusal_is_explicit_never_silent_closure() {
        for backend in [
            ClosureBackend::Pcid,
            ClosureBackend::Mte,
            ClosureBackend::Inactive,
        ] {
            assert!(!backend.can_close());
            assert_eq!(
                backend.apply(FrameCloseDecision::Close),
                FrameCloseDecision::BackendCannotClose
            );
            // Non-close verdicts pass through unchanged.
            assert_eq!(
                backend.apply(FrameCloseDecision::Disabled),
                FrameCloseDecision::Disabled
            );
        }
        assert!(ClosureBackend::Pks.can_close());
        assert_eq!(
            ClosureBackend::Pks.apply(FrameCloseDecision::Close),
            FrameCloseDecision::Close
        );
        assert!(FrameClosePrerequisites::ALL.all_met());
        assert_eq!(FrameClosePrerequisites::ALL.missing_mask(), 0);
    }

    #[test]
    fn boundary_types_cover_audited_families() {
        // Copy families fit the copy budget by construction of
        // the wrapper; the GPU shape is a recorded refusal.
        assert_eq!(
            CopyIn::new(NetDescriptor {
                slot: 1,
                len: 64,
                flags: 0,
                generation: 2
            })
            .get()
            .slot,
            1
        );
        assert_eq!(
            CopyOut::new(InputReport {
                report_id: 1,
                len: 4,
                buttons: 0,
                x: -1,
                y: 2
            })
            .get()
            .x,
            -1
        );
        assert_eq!(WifiCommand::DISCIPLINE, TransferDiscipline::Copy);
        assert_eq!(SoundPeriod::DISCIPLINE, TransferDiscipline::Copy);
        assert_eq!(BlockRequest::DISCIPLINE, TransferDiscipline::Copy);
        assert_eq!(UsbTransfer::DISCIPLINE, TransferDiscipline::Copy);
        assert_eq!(
            GpuSubmissionState::DISCIPLINE,
            TransferDiscipline::Forbidden
        );
        let cfg = SharedRo::new(SharedDeviceConfig {
            domain: DomainId::DRIVER_0,
            generation: 1,
            queue_depth: 64,
        });
        assert_eq!(cfg.queue_depth, 64);
    }

    #[test]
    fn census_has_no_unexplained_per_item_switch_on_fast_paths() {
        // Only the two recorded-debt rows (KABI surface, GPU) may
        // switch per item; every audited datapath must not.
        for row in CHATTY_CROSSINGS {
            if row.switch_per_item {
                assert!(
                    matches!(row.interface, "kabi" | "gpu"),
                    "unexpected per-item switch: {} {}",
                    row.interface,
                    row.crossing
                );
            }
        }
    }
}
