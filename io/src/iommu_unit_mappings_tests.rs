// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. `Unit` answers as the device model of
// a virtio IOMMU must (VirtIO 1.2 §5.13.6), and the tests hold what
// `viommu_replay_mappings` and `viommu_get_resv_regions` in Linux v7.4
// `drivers/iommu/virtio-iommu.c` provide.

//! An IOMMU that is told every mapping, instead of walking the domain's page
//! table, and that says which addresses a device cannot use
//! (`io/iommu/perdomain`).

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::iommu::{
    self, Bdf, DirectMapping, DmaBlock, IommuHw, IommuPerms, PageTableFormat, ReservedRange,
};
use crate::IoError;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Mapping {
    domain: u16,
    iova: u64,
    phys: u64,
    len: u64,
}

/// A domain exists here while a requester is attached to it, and its mappings
/// go with the last one.
struct Unit {
    attached: IrqSafeSpinLock<TcbVec<(u16, Bdf)>>,
    mappings: IrqSafeSpinLock<TcbVec<Mapping>>,
}

static UNIT: Unit = Unit {
    attached: IrqSafeSpinLock::new(TcbVec::new()),
    mappings: IrqSafeSpinLock::new(TcbVec::new()),
};

/// Requesters on this bus cannot use [`WINDOW`]. On the next one they have a
/// direct mapping there, and on the one after that the unit does not say.
const RESERVING_BUS: u8 = 0x68;
const DIRECT_BUS: u8 = 0x69;
const SILENT_BUS: u8 = 0x6a;
/// The top of the 32-bit addresses, where the allocator starts.
const WINDOW: ReservedRange = ReservedRange {
    start: 0xffff_0000,
    last: 0xffff_ffff,
    msi: false,
};

impl Unit {
    /// What the unit translates `iova` to for `domain`.
    fn translate(&self, domain: u16, iova: u64) -> Option<u64> {
        self.mappings
            .lock()
            .iter()
            .find(|m| m.domain == domain && (m.iova..m.iova + m.len).contains(&iova))
            .map(|m| m.phys + (iova - m.iova))
    }

    fn has(&self, domain: u16) -> bool {
        self.attached.lock().iter().any(|(d, _)| *d == domain)
    }
}

impl IommuHw for Unit {
    fn name(&self) -> &'static str {
        "unit that is told its mappings"
    }
    fn format(&self) -> PageTableFormat {
        PageTableFormat::AmdV1
    }
    fn coherent_walk(&self) -> bool {
        true
    }
    fn attach(&self, bdf: Bdf, domain_id: u16, _root: u64, _levels: u8) -> Result<(), IoError> {
        self.attached.lock().push((domain_id, bdf));
        Ok(())
    }
    fn block_unattached(&self) -> Result<(), IoError> {
        Ok(())
    }
    fn detach(&self, bdf: Bdf, domain_id: u16) -> Result<(), IoError> {
        self.attached.lock().retain(|a| *a != (domain_id, bdf));
        if !self.has(domain_id) {
            self.mappings.lock().retain(|m| m.domain != domain_id);
        }
        Ok(())
    }
    fn flush_iotlb(&self, _domain_id: u16, _iova: u64, _len: u64) -> Result<(), IoError> {
        Ok(())
    }
    fn direct_mappings(&self, bdf: Bdf) -> alloc::vec::Vec<DirectMapping> {
        if bdf.bus() != DIRECT_BUS {
            return alloc::vec::Vec::new();
        }
        alloc::vec![DirectMapping {
            start: WINDOW.start,
            end: WINDOW.start + 0x1000,
            perms: IommuPerms::WRITE,
        }]
    }
    fn reserved_ranges(&self, bdf: Bdf) -> Result<alloc::vec::Vec<ReservedRange>, IoError> {
        match bdf.bus() {
            RESERVING_BUS => Ok(alloc::vec![WINDOW]),
            SILENT_BUS => Err(IoError::NotMapped),
            _ => Ok(alloc::vec::Vec::new()),
        }
    }
    fn holds_mappings(&self) -> bool {
        true
    }
    fn map_range(
        &self,
        domain: u16,
        iova: u64,
        phys: u64,
        len: u64,
        _perms: IommuPerms,
    ) -> Result<(), IoError> {
        if !self.has(domain) {
            return Err(IoError::NotMapped);
        }
        let mut mappings = self.mappings.lock();
        if mappings
            .iter()
            .any(|m| m.domain == domain && m.iova < iova + len && iova < m.iova + m.len)
        {
            return Err(IoError::DomainMismatch);
        }
        mappings.push(Mapping {
            domain,
            iova,
            phys,
            len,
        });
        Ok(())
    }
    fn unmap_range(&self, domain: u16, iova: u64, len: u64) -> Result<(), IoError> {
        self.mappings
            .lock()
            .retain(|m| m.domain != domain || m.iova < iova || m.iova + m.len > iova + len);
        Ok(())
    }
}

/// Run `f` with [`UNIT`] translating, and with a page to map.
fn with_unit(f: impl FnOnce(u64) -> Result<(), &'static str>) -> TestResult {
    let Ok(frame) = narf_memory::alloc_pages_on(0, 0) else {
        return TestResult::Skip("frame allocator unavailable");
    };
    let empty = || {
        iommu::__reset_for_test();
        UNIT.attached.lock().clear();
        UNIT.mappings.lock().clear();
    };
    empty();
    let result = match iommu::enable_per_domain(&UNIT) {
        Ok(()) => f(frame.start_address().raw()),
        Err(_) => Err("enable_per_domain refused"),
    };
    empty();
    narf_memory::free_pages(frame, 0);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// A reset blocks the device's DMA and restores it. Its buffers are still
/// mapped then, so the unit, which forgot them, has to be told again: but not
/// of one that was unmapped meanwhile, whose page is someone else's.
fn mappings_return_with_the_first_requester() -> TestResult {
    with_unit(|phys| {
        let bdf = Bdf::new(0x66, 0, 0);
        let domain = iommu::default_domain(bdf).map_err(|_| "domain")?;
        let id = domain.domain_id();
        let map = || {
            domain
                .map(0, phys, 4096, IommuPerms::READ_WRITE)
                .map_err(|_| "map")
        };
        let (kept, dropped) = (map()?, map()?);
        if UNIT.translate(id, kept) != Some(phys) {
            return Err("the unit was not told of a mapping");
        }
        if iommu::block_device_dma(bdf) != Ok(DmaBlock::Blocked)
            || UNIT.translate(id, kept).is_some()
        {
            return Err("the unit kept a domain without a requester");
        }
        domain
            .unmap(dropped, 4096)
            .map_err(|_| "unmap with the device blocked")?;
        // The unit has no such domain now, and gets this one later.
        let new = map().map_err(|_| "map with the device blocked")?;
        if domain.quarantined_pages() != 0 {
            return Err("an address was lost to an unmap that had nothing to do");
        }
        iommu::restore_device_dma(bdf).map_err(|_| "restore")?;
        if UNIT.translate(id, kept) != Some(phys) || UNIT.translate(id, new) != Some(phys) {
            return Err("a restored device cannot reach its buffers");
        }
        if new != dropped && UNIT.translate(id, dropped).is_some() {
            return Err("an unmapped buffer came back");
        }
        for iova in [kept, new] {
            domain.unmap(iova, 4096).map_err(|_| "unmap")?;
        }
        if UNIT.mappings.lock().is_empty() {
            Ok(())
        } else {
            Err("the unit kept a mapping")
        }
    })
}
kernel_test_in!(
    "io/iommu/perdomain",
    mappings_return_with_the_first_requester
);

/// Another requester of the domain is no reason to send anything again.
fn a_second_requester_finds_the_mappings() -> TestResult {
    with_unit(|phys| {
        let (a, b) = (Bdf::new(0x66, 0, 0), Bdf::new(0x66, 0, 1));
        let domain = iommu::default_domain(a).map_err(|_| "domain")?;
        let id = domain.domain_id();
        let iova = domain
            .map(0, phys, 4096, IommuPerms::READ_WRITE)
            .map_err(|_| "map")?;
        domain.attach(b).map_err(|_| "attach the second one")?;
        domain.detach(a).map_err(|_| "detach the first one")?;
        if UNIT.translate(id, iova) != Some(phys) || UNIT.mappings.lock().len() != 1 {
            return Err("the second requester cannot reach the buffer");
        }
        domain.attach(a).map_err(|_| "attach the first one again")?;
        domain.detach(b).map_err(|_| "detach the second one")?;
        domain.unmap(iova, 4096).map_err(|_| "unmap")
    })
}
kernel_test_in!("io/iommu/perdomain", a_second_requester_finds_the_mappings);

/// Addresses that a device cannot use are never its DMA addresses, whether the
/// caller asks for any address or for one of them.
fn reserved_ranges_are_no_dma_addresses() -> TestResult {
    with_unit(|phys| {
        let reserving = Bdf::new(RESERVING_BUS, 0, 0);
        let domain = iommu::default_domain(reserving).map_err(|_| "domain")?;
        let rw = IommuPerms::READ_WRITE;
        let any = domain
            .map_below(phys, 4096, rw, u64::from(u32::MAX), true)
            .map_err(|_| "map")?;
        if (WINDOW.start..=WINDOW.last).contains(&any) {
            return Err("a reserved address was handed out");
        }
        if domain.map(WINDOW.start, phys, 4096, rw) != Err(IoError::OutOfIova) {
            return Err("a reserved address was mapped on request");
        }
        domain.unmap(any, 4096).map_err(|_| "unmap")?;

        // The same allocator does hand it out where nothing is reserved. Then
        // a device that cannot use it may not join.
        let free = Bdf::new(0x66, 0, 0);
        let domain = iommu::default_domain(free).map_err(|_| "second domain")?;
        let used = domain
            .map_below(phys, 4096, rw, u64::from(u32::MAX), true)
            .map_err(|_| "second map")?;
        if !(WINDOW.start..=WINDOW.last).contains(&used) {
            return Err("the window is not where the allocator starts");
        }
        let late = Bdf::new(RESERVING_BUS, 0, 1);
        if domain.attach(late) != Err(IoError::DomainMismatch)
            || UNIT.attached.lock().iter().any(|(_, bdf)| *bdf == late)
        {
            return Err("a device joined although it cannot use a mapping");
        }
        domain.unmap(used, 4096).map_err(|_| "second unmap")?;
        domain.attach(late).map_err(|_| "join")?;
        domain.detach(late).map_err(|_| "leave")
    })
}
kernel_test_in!("io/iommu/perdomain", reserved_ranges_are_no_dma_addresses);

/// A device whose unit does not say what it cannot use gets no DMA.
fn unknown_reserved_ranges_refuse_the_device() -> TestResult {
    with_unit(|_| {
        let bdf = Bdf::new(SILENT_BUS, 0, 0);
        if iommu::default_domain(bdf).is_ok() || !iommu::device_dma_blocked(bdf) {
            return Err("a device was attached without its reserved ranges");
        }
        Ok(())
    })
}
kernel_test_in!(
    "io/iommu/perdomain",
    unknown_reserved_ranges_refuse_the_device
);

/// A direct mapping is sent like the others, once for each domain that the
/// unit makes.
fn direct_mappings_are_sent_to_the_unit() -> TestResult {
    with_unit(|_| {
        let bdf = Bdf::new(DIRECT_BUS, 0, 0);
        let domain = iommu::default_domain(bdf).map_err(|_| "domain")?;
        let id = domain.domain_id();
        let sent = || UNIT.translate(id, WINDOW.start) == Some(WINDOW.start);
        if !sent() {
            return Err("the unit was not told of a direct mapping");
        }
        let peer = Bdf::new(DIRECT_BUS, 0, 1);
        domain
            .attach(peer)
            .map_err(|_| "a peer with the same one")?;
        domain.detach(peer).map_err(|_| "detach the peer")?;
        if iommu::block_device_dma(bdf) != Ok(DmaBlock::Blocked) || sent() {
            return Err("block");
        }
        iommu::restore_device_dma(bdf).map_err(|_| "restore")?;
        if !sent() {
            return Err("a restored device lost its direct mapping");
        }
        Ok(())
    })
}
kernel_test_in!("io/iommu/perdomain", direct_mappings_are_sent_to_the_unit);
