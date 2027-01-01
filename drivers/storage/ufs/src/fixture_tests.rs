// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the GS201 UFS slice (#5687): a modelled ops seam
//! records the bring-up conversation, an FDT fixture exercises the
//! DT decode, and the partition policy / crypto boundary /
//! enumeration model are driven through their refusal matrices.
//! No silicon, no MMIO, no DMA anywhere in here.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, kt_assert_ne, TestResult};

use crate::crypto_boundary::{key_owner, sanitize_utrd, CryptoGrant, GrantError, KeyOwner};
use crate::enumerate::{EnumError, PartitionEntry, Table};
use crate::glue::{
    decode_node, vendor_regs, BringUp, DecodeError, GlueError, GlueOps, NodeDesc, Phase, SysMmu,
    COMPATIBLE, PANTHER_HCI_BASE,
};
use crate::policy::{authorize, authorize_raw, classify, Access, Denied, Designation, Op};

/// SysMMU ops fixture: steps succeed; semantics are modelled, not
/// register claims (#5735).
#[derive(Debug)]
struct SysMmuFixtureOps;

impl narf_io::sysmmu::SysMmuHwOps for SysMmuFixtureOps {
    fn block(&mut self, _u: &narf_io::sysmmu::UnitDesc) -> Result<(), narf_io::sysmmu::Error> {
        Ok(())
    }
    fn program_root(
        &mut self,
        _u: &narf_io::sysmmu::UnitDesc,
        _r: u64,
    ) -> Result<(), narf_io::sysmmu::Error> {
        Ok(())
    }
    fn invalidate(&mut self, _u: &narf_io::sysmmu::UnitDesc) -> Result<(), narf_io::sysmmu::Error> {
        Ok(())
    }
    fn enable(&mut self, _u: &narf_io::sysmmu::UnitDesc) -> Result<(), narf_io::sysmmu::Error> {
        Ok(())
    }
    fn disable_to_blocked(
        &mut self,
        _u: &narf_io::sysmmu::UnitDesc,
    ) -> Result<(), narf_io::sysmmu::Error> {
        Ok(())
    }
}

// ── Modelled hardware seam ────────────────────────────────────────

#[derive(Debug, Default)]
struct FixtureOps {
    log: Vec<String>,
    fail_next_clock: bool,
}

impl GlueOps for FixtureOps {
    fn power_domain_on(&mut self) -> Result<(), GlueError> {
        self.log.push(String::from("pd-on"));
        Ok(())
    }
    fn leave_regulators(&mut self) {
        self.log.push(String::from("rails-left"));
    }
    fn clock_enable(&mut self, name: &str) -> Result<(), GlueError> {
        if self.fail_next_clock {
            self.fail_next_clock = false;
            return Err(GlueError::OpsFailed);
        }
        self.log.push(alloc::format!("clk-on:{name}"));
        Ok(())
    }
    fn clock_disable(&mut self, name: &str) -> Result<(), GlueError> {
        self.log.push(alloc::format!("clk-off:{name}"));
        Ok(())
    }
    fn phy_reset_pulse(&mut self) -> Result<(), GlueError> {
        self.log.push(String::from("phy-reset"));
        Ok(())
    }
    fn phy_init(&mut self) -> Result<(), GlueError> {
        self.log.push(String::from("phy-init"));
        Ok(())
    }
    fn hci_write(&mut self, offset: usize, value: u32) -> Result<(), GlueError> {
        self.log.push(alloc::format!("hci:{offset:#x}={value:#x}"));
        Ok(())
    }
    fn link_startup(&mut self) -> Result<(), GlueError> {
        self.log.push(String::from("link-up"));
        Ok(())
    }
}

fn panther_desc() -> NodeDesc {
    NodeDesc {
        windows: vec![(PANTHER_HCI_BASE, 0x200), (0x1470_1100, 0x100)],
        clock_names: vec![
            String::from("core"),
            String::from("aclk"),
            String::from("unipro"),
        ],
        has_power_domains: true,
        has_iommus: false,
        has_fmp: true,
        has_resets: true,
    }
}

// ── DT decode ─────────────────────────────────────────────────────

fn ufs_blob(clock_names: &[u8], compatible: &str) -> Vec<u8> {
    let mut b = narf_bus::of_cpu::FdtBuilder::new();
    b.begin("soc@0")
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[2]);
    b.begin("ufs@14700000")
        .string("compatible", compatible)
        .cells("reg", &[0, 0x1470_0000, 0, 0x200, 0, 0x1470_1100, 0, 0x100])
        .prop("clock-names", clock_names)
        .cells("clocks", &[1, 2, 3])
        .cells("power-domains", &[4, 5])
        .cells("fmp-id", &[0])
        .cells("smu-id", &[0])
        .cells("resets", &[7, 8])
        .end();
    b.end();
    b.finish()
}

fn fixture_dt_decode_panther_node() -> TestResult {
    let blob = ufs_blob(b"core\0aclk\0unipro\0", COMPATIBLE);
    let desc = match decode_node(&blob, "/soc@0/ufs@14700000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("dt decode refused panther node"),
    };
    kt_assert_eq!(desc.windows[0], (PANTHER_HCI_BASE, 0x200));
    kt_assert_eq!(desc.windows.len(), 2);
    kt_assert_eq!(desc.clock_names.len(), 3);
    kt_assert!(desc.has_power_domains && desc.has_fmp && desc.has_resets);
    // Stock panther DT: no iommus for UFS (secure FMP/SMU path).
    kt_assert!(!desc.has_iommus);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_dt_decode_panther_node);

fn fixture_dt_decode_refusals() -> TestResult {
    // Wrong compatible: not our node.
    let blob = ufs_blob(b"core\0", "samsung,exynos-mmc");
    kt_assert_eq!(
        decode_node(&blob, "/soc@0/ufs@14700000"),
        Err(DecodeError::NotUfsNode)
    );
    // No core clock: HCI ordering unenforceable, refused.
    let blob = ufs_blob(b"aclk\0unipro\0", COMPATIBLE);
    kt_assert_eq!(
        decode_node(&blob, "/soc@0/ufs@14700000"),
        Err(DecodeError::NoCoreClock)
    );
    // Absent path.
    kt_assert_eq!(
        decode_node(&blob, "/soc@0/ufs@0"),
        Err(DecodeError::NotUfsNode)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_dt_decode_refusals);

// ── Bring-up sequence ─────────────────────────────────────────────

fn fixture_bringup_order_and_gates() -> TestResult {
    let mut ops = FixtureOps::default();
    let mut up = BringUp::new(panther_desc());

    // HCI access before the core clock: refused, hardware untouched.
    kt_assert_eq!(
        up.hci_write(&mut ops, vendor_regs::HCI_MISC, 1),
        Err(GlueError::HciUnclocked)
    );
    kt_assert!(ops.log.is_empty());
    // Out-of-order phases refused.
    kt_assert_eq!(up.link_startup(&mut ops), Err(GlueError::OutOfOrder));

    kt_assert_eq!(up.power_and_clocks(&mut ops), Ok(()));
    kt_assert_eq!(up.phase(), Phase::Clocked);
    kt_assert_eq!(
        up.phy_and_host(
            &mut ops,
            &[
                (vendor_regs::HCI_CLKSTOP_CTRL, 0),
                (vendor_regs::HCI_MISC, 0)
            ]
        ),
        Ok(())
    );
    kt_assert_eq!(up.link_startup(&mut ops), Ok(()));
    kt_assert_eq!(up.phase(), Phase::LinkUp);

    // The recorded conversation, in order: PD on, rails left, clocks
    // in DT order, PHY, vendor regs, HCE, link.
    let want: Vec<String> = [
        "pd-on",
        "rails-left",
        "clk-on:core",
        "clk-on:aclk",
        "clk-on:unipro",
        "phy-reset",
        "phy-init",
        "hci:0xb0=0x0",
        "hci:0xb4=0x0",
        "hci:0x34=0x1",
        "link-up",
    ]
    .iter()
    .map(|s| String::from(*s))
    .collect();
    kt_assert_eq!(ops.log, want);

    // DMA fail-closed: bootloader-open SysMMU authorizes nothing.
    kt_assert_eq!(up.sysmmu(), SysMmu::BootloaderOpen);
    kt_assert_eq!(up.authorize_dma(), Err(GlueError::SysMmuNotAttached));
    // No evidence, no attach: the secure-side path is unproven.
    let mut domain = narf_io::sysmmu::Domain::new(
        narf_io::sysmmu::RequesterKey::SecureSideProven,
        Vec::new(),
        40,
    )
    .expect("domain");
    let mut sysmmu_ops = SysMmuFixtureOps;
    domain
        .attach(&mut sysmmu_ops, narf_io::sysmmu::PowerState::OnVerified, 0)
        .expect("attach");
    kt_assert_eq!(
        up.sysmmu_attached(&domain, None),
        Err(GlueError::SysMmuNotAttached)
    );
    let evidence =
        narf_io::sysmmu::UfsTranslationEvidence::new("fixture citation").expect("evidence");
    kt_assert_eq!(up.sysmmu_attached(&domain, Some(evidence)), Ok(()));
    kt_assert_eq!(up.authorize_dma(), Ok(()));

    // Teardown: core clock off last; HCI refused afterwards.
    kt_assert_eq!(up.clocks_off(&mut ops), Ok(()));
    kt_assert_eq!(ops.log.last().map(String::as_str), Some("clk-off:core"));
    kt_assert_eq!(
        up.hci_write(&mut ops, vendor_regs::HCI_MISC, 1),
        Err(GlueError::HciUnclocked)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_bringup_order_and_gates);

fn fixture_bringup_clock_failure_stays_cold() -> TestResult {
    let mut ops = FixtureOps {
        fail_next_clock: true,
        ..FixtureOps::default()
    };
    let mut up = BringUp::new(panther_desc());
    kt_assert_eq!(up.power_and_clocks(&mut ops), Err(GlueError::OpsFailed));
    kt_assert_eq!(up.phase(), Phase::Cold);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/ufs",
    fixture_bringup_clock_failure_stays_cold
);

// ── Partition policy ──────────────────────────────────────────────

fn fixture_policy_never_write_and_userdata() -> TestResult {
    let d = Designation::new("narf_rootfs").expect("designation");
    for name in [
        "boot_a",
        "boot_b",
        "vendor_boot_a",
        "vbmeta_b",
        "super",
        "persist",
        "modem_a",
        "efs",
        "metadata",
        "misc",
        "dtbo_a",
        "init_boot_b",
    ] {
        kt_assert_eq!(classify(name, Some(&d)), Access::NeverWrite);
        kt_assert_eq!(
            authorize(Access::NeverWrite, Op::Write, 0, 1, 1024),
            Err(Denied::NeverWrite)
        );
        // Designation cannot override the list.
        kt_assert!(Designation::new(name).is_err());
    }
    // userdata: guarded, cannot be designated, writes/discards/
    // flushes refused, reads allowed.
    kt_assert_eq!(classify("userdata", Some(&d)), Access::UserdataGuarded);
    kt_assert!(Designation::new("userdata").is_err());
    for op in [Op::Write, Op::Discard, Op::Flush] {
        kt_assert_eq!(
            authorize(Access::UserdataGuarded, op, 0, 1, 1024),
            Err(Denied::UserdataGuarded)
        );
    }
    kt_assert_eq!(
        authorize(Access::UserdataGuarded, Op::Read, 0, 1, 1024),
        Ok(())
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/ufs",
    fixture_policy_never_write_and_userdata
);

fn fixture_policy_designated_only_writable() -> TestResult {
    let d = Designation::new("narf_rootfs").expect("designation");
    kt_assert_eq!(classify("narf_rootfs", Some(&d)), Access::DesignatedRootfs);
    // Exact-name match: a slotted sibling is not designated.
    kt_assert_eq!(classify("narf_rootfs_a", Some(&d)), Access::UnknownReadOnly);
    // Unknown partitions and the no-designation case: read-only.
    kt_assert_eq!(classify("product", Some(&d)), Access::UnknownReadOnly);
    kt_assert_eq!(classify("narf_rootfs", None), Access::UnknownReadOnly);
    kt_assert_eq!(
        authorize(Access::UnknownReadOnly, Op::Write, 0, 1, 1024),
        Err(Denied::NotDesignated)
    );
    // Designated: writes inside the extent pass, escapes refuse.
    kt_assert_eq!(
        authorize(Access::DesignatedRootfs, Op::Write, 100, 10, 1024),
        Ok(())
    );
    kt_assert_eq!(
        authorize(Access::DesignatedRootfs, Op::Write, 1020, 10, 1024),
        Err(Denied::OutOfBounds)
    );
    kt_assert_eq!(
        authorize(Access::DesignatedRootfs, Op::Write, u64::MAX - 1, 4, 1024),
        Err(Denied::OutOfBounds)
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/ufs",
    fixture_policy_designated_only_writable
);

fn fixture_policy_raw_lba_guard() -> TestResult {
    let extent = Some((10_000, 19_999));
    // Inside the designated extent: writable.
    kt_assert_eq!(authorize_raw(extent, Op::Write, 10_000, 1), Ok(()));
    kt_assert_eq!(authorize_raw(extent, Op::Write, 19_990, 10), Ok(()));
    // GPT header area, gaps, straddles, past the end: refused.
    for (lba, count) in [(0, 1), (1, 33), (9_999, 2), (19_999, 2), (20_000, 1)] {
        kt_assert_eq!(
            authorize_raw(extent, Op::Write, lba, count),
            Err(Denied::OutsideDesignated)
        );
    }
    // No designation: nothing writable anywhere; reads still fine.
    kt_assert_eq!(
        authorize_raw(None, Op::Write, 10_000, 1),
        Err(Denied::OutsideDesignated)
    );
    kt_assert_eq!(authorize_raw(None, Op::Read, 0, 34), Ok(()));
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_policy_raw_lba_guard);

// ── Enumeration model ─────────────────────────────────────────────

fn entry(name: &str, first: u64, last: u64) -> PartitionEntry {
    PartitionEntry {
        name: String::from(name),
        first_lba: first,
        last_lba: last,
    }
}

fn fixture_enumeration_classifies_and_resolves() -> TestResult {
    let d = Designation::new("narf_rootfs").expect("designation");
    let table = match Table::build(
        vec![
            entry("boot_a", 2048, 4095),
            entry("super", 4096, 8191),
            entry("userdata", 8192, 16383),
            entry("narf_rootfs", 16384, 32767),
        ],
        65536,
        Some(&d),
    ) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("enumeration refused valid table"),
    };
    kt_assert_eq!(table.designated_extent(), Some((16384, 32767)));
    kt_assert_eq!(
        table.by_name("userdata").map(|p| p.access),
        Some(Access::UserdataGuarded)
    );
    kt_assert_eq!(
        table.by_name("super").map(|p| p.access),
        Some(Access::NeverWrite)
    );
    // The raw guard fed from the table confines writes to rootfs.
    kt_assert_eq!(
        authorize_raw(table.designated_extent(), Op::Write, 8192, 1),
        Err(Denied::OutsideDesignated)
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/ufs",
    fixture_enumeration_classifies_and_resolves
);

fn fixture_enumeration_refuses_malformed() -> TestResult {
    let d = Designation::new("narf_rootfs").expect("designation");
    kt_assert_eq!(
        Table::build(vec![entry("a", 10, 5)], 1024, None),
        Err(EnumError::EmptyExtent)
    );
    kt_assert_eq!(
        Table::build(vec![entry("a", 0, 2048)], 1024, None),
        Err(EnumError::PastCapacity)
    );
    kt_assert_eq!(
        Table::build(vec![entry("a", 0, 99), entry("b", 50, 149)], 1024, None),
        Err(EnumError::Overlap)
    );
    kt_assert_eq!(
        Table::build(
            vec![entry("narf_rootfs", 0, 99), entry("narf_rootfs", 100, 199)],
            1024,
            Some(&d)
        ),
        Err(EnumError::DuplicateName)
    );
    kt_assert_eq!(
        Table::build(vec![entry("userdata", 0, 99)], 1024, Some(&d)),
        Err(EnumError::DesignatedMissing)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_enumeration_refuses_malformed);

// ── Inline-crypto boundary ────────────────────────────────────────

fn fixture_crypto_boundary() -> TestResult {
    use narf_drivers_storage_core::ufs::{CommandType, DataDir, OcsStatus, Utrd};
    let base = Utrd {
        command_type: CommandType::Scsi,
        data_dir: DataDir::DeviceToHost,
        interrupt: false,
        crypto: true, // stale marking from a reused descriptor
        cci: 7,
        ocs: OcsStatus::Success,
        ucd_phys: 0,
        response_offset_bytes: 0,
        response_length_bytes: 0,
        prdt_offset_bytes: 0,
        prdt_entry_count: 0,
    };
    // No grant: crypto marking stripped.
    let stripped = sanitize_utrd(base, None);
    kt_assert!(!stripped.crypto && stripped.cci == 0);
    // Grant refused before SysMMU attach, and for absent slots.
    kt_assert_eq!(
        CryptoGrant::issue(SysMmu::BootloaderOpen, 0, 8),
        Err(GrantError::SysMmuNotAttached)
    );
    kt_assert_eq!(
        CryptoGrant::issue(SysMmu::Attached, 8, 8),
        Err(GrantError::NoSuchSlot)
    );
    kt_assert_eq!(
        CryptoGrant::issue(SysMmu::Attached, 0, 0),
        Err(GrantError::NoSuchSlot)
    );
    // Attached + valid slot: grant stamps CCI.
    let grant = CryptoGrant::issue(SysMmu::Attached, 3, 8).expect("grant");
    let stamped = sanitize_utrd(base, Some(grant));
    kt_assert!(stamped.crypto && stamped.cci == 3);
    // userdata keys are Android's; rootfs carries no inline crypto.
    kt_assert_eq!(key_owner("userdata"), KeyOwner::AndroidKeystore);
    kt_assert_eq!(key_owner("narf_rootfs"), KeyOwner::None);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_crypto_boundary);

// ── Transfer queue (round 3) ──────────────────────────────────────

fn queue_request(op: Op, access: Access) -> crate::queue::Request {
    crate::queue::Request {
        op,
        access,
        offset_lba: 0,
        count_lbas: 8,
        partition_lbas: 1024,
        ucd_iova: 0x10_0000,
        segments: vec![(0x20_0000, 4096)],
    }
}

fn fixture_queue_submission_gates() -> TestResult {
    use crate::queue::{Queue, QueueError};
    kt_assert_eq!(Queue::new(0, 512), Err(QueueError::BadQueueShape));
    kt_assert_eq!(Queue::new(33, 512), Err(QueueError::BadQueueShape));
    kt_assert_eq!(Queue::new(8, 1024), Err(QueueError::BadQueueShape));
    let mut queue = Queue::new(2, 512).expect("queue");
    // No translation: even a read refuses, occupying no slot.
    let read = queue_request(Op::Read, Access::UnknownReadOnly);
    kt_assert_eq!(
        queue.submit(SysMmu::BootloaderOpen, &read, None),
        Err(QueueError::NoTranslation)
    );
    kt_assert_eq!(queue.in_flight(), 0);
    // Default nothing writable: write to undesignated/userdata/
    // never-write refuses at policy even with translation.
    for access in [
        Access::UnknownReadOnly,
        Access::UserdataGuarded,
        Access::NeverWrite,
    ] {
        let write = queue_request(Op::Write, access);
        kt_assert!(matches!(
            queue.submit(SysMmu::Attached, &write, None),
            Err(QueueError::Policy(_))
        ));
    }
    kt_assert_eq!(queue.in_flight(), 0);
    // Designated write + read submit into slots 0 and 1 with
    // doorbell masks; a third is backpressure, not overwrite.
    let write = queue_request(Op::Write, Access::DesignatedRootfs);
    let first = queue.submit(SysMmu::Attached, &write, None).expect("write");
    kt_assert_eq!((first.slot, first.doorbell_mask), (0, 0b01));
    kt_assert!(!first.utrd.crypto && first.utrd.cci == 0);
    kt_assert_eq!(first.utrd.prdt_entry_count, 1);
    let second = queue.submit(SysMmu::Attached, &read, None).expect("read");
    kt_assert_eq!((second.slot, second.doorbell_mask), (1, 0b10));
    kt_assert_eq!(
        queue.submit(SysMmu::Attached, &read, None),
        Err(QueueError::QueueFull)
    );
    kt_assert_eq!(queue.in_flight(), 2);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_queue_submission_gates);

fn fixture_queue_descriptor_consistency() -> TestResult {
    use crate::queue::{Queue, QueueError};
    let mut queue = Queue::new(4, 512).expect("queue");
    let base = queue_request(Op::Write, Access::DesignatedRootfs);
    // PRDT total != LBA bytes, zero IOVA, overlapping segments,
    // no-data op carrying segments: all refuse, no slot taken.
    for segments in [
        vec![(0x20_0000, 2048)],
        vec![(0, 4096)],
        vec![(0x20_0000, 2048), (0x20_0400, 2048)],
        vec![],
    ] {
        let mut request = base.clone();
        request.segments = segments;
        kt_assert_eq!(
            queue.submit(SysMmu::Attached, &request, None),
            Err(QueueError::BadDescriptor)
        );
    }
    let mut flush = queue_request(Op::Flush, Access::DesignatedRootfs);
    kt_assert_eq!(
        queue.submit(SysMmu::Attached, &flush, None),
        Err(QueueError::BadDescriptor)
    );
    flush.segments = vec![];
    let submitted = queue.submit(SysMmu::Attached, &flush, None).expect("flush");
    kt_assert_eq!(submitted.utrd.prdt_entry_count, 0);
    // Split segments summing exactly submit; PRDT projection
    // preserves order and counts.
    let mut split = base.clone();
    split.segments = vec![(0x20_0000, 1024), (0x30_0000, 3072)];
    let prdt = Queue::prdt(&split);
    kt_assert_eq!(prdt.len(), 2);
    kt_assert_eq!((prdt[1].data_addr, prdt[1].byte_count), (0x30_0000, 3072));
    kt_assert!(queue.submit(SysMmu::Attached, &split, None).is_ok());
    // Adjacent half-open DMA ranges do not overlap.
    split.segments = vec![(0x20_0000, 2048), (0x20_0800, 2048)];
    kt_assert!(queue.submit(SysMmu::Attached, &split, None).is_ok());
    // Crypto grant stamps the descriptor; without one it is clean
    // even though the request is otherwise identical.
    let grant = CryptoGrant::issue(SysMmu::Attached, 2, 8).expect("grant");
    let stamped = queue
        .submit(SysMmu::Attached, &base, Some(grant))
        .expect("stamped");
    kt_assert!(stamped.utrd.crypto && stamped.utrd.cci == 2);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_queue_descriptor_consistency);

fn fixture_queue_completion_and_quarantine() -> TestResult {
    use crate::queue::{Completion, Queue, QueueError};
    use narf_drivers_storage_core::ufs::OcsStatus;
    let mut queue = Queue::new(2, 512).expect("queue");
    let read = queue_request(Op::Read, Access::UnknownReadOnly);
    let first = queue.submit(SysMmu::Attached, &read, None).expect("read");
    let second = queue.submit(SysMmu::Attached, &read, None).expect("read2");
    // Clean completion frees the slot; double completion refuses.
    let mut done = first.utrd;
    done.ocs = OcsStatus::Success;
    kt_assert_eq!(queue.complete(first.slot, &done), Ok(Completion::Success));
    kt_assert_eq!(
        queue.complete(first.slot, &done),
        Err(QueueError::NotInFlight)
    );
    // Device-reported failure completes (and frees) as Failed.
    let mut failed = second.utrd;
    failed.ocs = OcsStatus::Aborted;
    kt_assert_eq!(
        queue.complete(second.slot, &failed),
        Ok(Completion::Failed(OcsStatus::Aborted))
    );
    // Tampered read-back (device rewrote the UCD pointer)
    // quarantines: slot not freed, queue depth shrinks, only
    // operator reset recovers it.
    let third = queue.submit(SysMmu::Attached, &read, None).expect("read3");
    let mut tampered = third.utrd;
    tampered.ocs = OcsStatus::Success;
    tampered.ucd_phys = 0xdead_0000;
    kt_assert_eq!(
        queue.complete(third.slot, &tampered),
        Err(QueueError::DescriptorTampered)
    );
    kt_assert_eq!(queue.quarantined(), 1);
    kt_assert_eq!(
        queue.complete(third.slot, &done),
        Err(QueueError::NotInFlight)
    );
    let fourth = queue.submit(SysMmu::Attached, &read, None).expect("read4");
    kt_assert_ne!(fourth.slot, third.slot);
    kt_assert_eq!(
        queue.submit(SysMmu::Attached, &read, None),
        Err(QueueError::QueueFull)
    );
    queue.operator_reset_quarantine();
    kt_assert_eq!(queue.quarantined(), 0);
    kt_assert_eq!(queue.in_flight(), 1);
    kt_assert!(queue.submit(SysMmu::Attached, &read, None).is_ok());
    TestResult::Pass
}
kernel_test_in!(
    "drivers/storage/ufs",
    fixture_queue_completion_and_quarantine
);

fn fixture_queue_timeout_quarantine() -> TestResult {
    use crate::queue::{Completion, QuarantineReason, Queue, QueueError};
    use narf_drivers_storage_core::ufs::OcsStatus;
    let mut queue = Queue::new(2, 512).expect("queue");
    let read = queue_request(Op::Read, Access::UnknownReadOnly);
    let first = queue.submit(SysMmu::Attached, &read, None).expect("read");
    let second = queue.submit(SysMmu::Attached, &read, None).expect("read2");
    // Timeout quarantines: not in flight, not free, reason named.
    kt_assert_eq!(queue.timeout(first.slot), Ok(()));
    kt_assert_eq!(queue.in_flight(), 1);
    kt_assert_eq!(queue.quarantined(), 1);
    kt_assert_eq!(
        queue.quarantine_reason(first.slot),
        Some(QuarantineReason::Timeout)
    );
    kt_assert_eq!(queue.quarantine_reason(second.slot), None);
    // Late completion refuses distinctly and leaves quarantine;
    // double timeout refuses and changes nothing.
    let mut done = first.utrd;
    done.ocs = OcsStatus::Success;
    kt_assert_eq!(
        queue.complete(first.slot, &done),
        Err(QueueError::LateCompletion)
    );
    kt_assert_eq!(queue.timeout(first.slot), Err(QueueError::NotInFlight));
    kt_assert_eq!(queue.quarantined(), 1);
    // The timed-out slot is not reused: queue is full while the
    // other slot is in flight, even though one transfer is dead.
    kt_assert_eq!(
        queue.submit(SysMmu::Attached, &read, None),
        Err(QueueError::QueueFull)
    );
    // Completing the live slot frees only that slot.
    let mut done2 = second.utrd;
    done2.ocs = OcsStatus::Success;
    kt_assert_eq!(queue.complete(second.slot, &done2), Ok(Completion::Success));
    let third = queue.submit(SysMmu::Attached, &read, None).expect("read3");
    kt_assert_ne!(third.slot, first.slot);
    // Timeout of an out-of-range slot refuses; a free slot on a
    // fresh queue refuses too.
    kt_assert_eq!(queue.timeout(31), Err(QueueError::NotInFlight));
    let mut fresh = Queue::new(1, 512).expect("fresh");
    kt_assert_eq!(fresh.timeout(0), Err(QueueError::NotInFlight));
    // Operator reset recovers the timed-out slot and only it:
    // the live third transfer stays in flight.
    queue.operator_reset_quarantine();
    kt_assert_eq!(queue.quarantined(), 0);
    kt_assert_eq!(queue.quarantine_reason(first.slot), None);
    kt_assert_eq!(queue.in_flight(), 1);
    let fourth = queue.submit(SysMmu::Attached, &read, None).expect("read4");
    kt_assert_eq!(fourth.slot, first.slot);
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_queue_timeout_quarantine);

// ── Carved narf_rootfs proposal (#5687 remainder) ─────────────────

fn fixture_carve_proposal_matrix() -> TestResult {
    use crate::carve::{free_gaps, validate_carve, CarveError, CarveProposal, ROOTFS_NAME};
    // Android-shaped table, no rootfs yet; free space after userdata.
    let table = Table::build(
        vec![
            entry("boot_a", 2048, 4095),
            entry("super", 4096, 8191),
            entry("userdata", 8192, 16383),
        ],
        65536,
        None,
    )
    .expect("table");
    kt_assert_eq!(free_gaps(&table, 65536, 2048, 2048), vec![(16384, 63487)]);
    let ok = CarveProposal {
        name: ROOTFS_NAME,
        first_lba: 16384,
        last_lba: 32767,
        alignment_lbas: 2048,
        gpt_head_lbas: 2048,
        gpt_tail_lbas: 2048,
        min_lbas: 8192,
    };
    let plan = validate_carve(&table, 65536, &ok).expect("valid carve");
    kt_assert_eq!(plan.extent(), (16384, 32767));
    // Rebuilt table resolves the designation; super/userdata guards hold.
    let rebuilt = Table::build(
        vec![
            entry("boot_a", 2048, 4095),
            entry("super", 4096, 8191),
            entry("userdata", 8192, 16383),
            plan.entry(),
        ],
        65536,
        Some(plan.designation()),
    )
    .expect("rebuilt");
    kt_assert_eq!(rebuilt.designated_extent(), Some((16384, 32767)));
    kt_assert_eq!(
        authorize_raw(rebuilt.designated_extent(), Op::Write, 4096, 1),
        Err(Denied::OutsideDesignated)
    );
    kt_assert_eq!(
        authorize_raw(rebuilt.designated_extent(), Op::Write, 8192, 1),
        Err(Denied::OutsideDesignated)
    );
    // Refusal matrix: each corruption names its guard.
    let case = |p: CarveProposal| validate_carve(&table, 65536, &p).map(|_| ());
    let mut p = ok;
    p.name = "narf_rootfs_a";
    kt_assert_eq!(case(p), Err(CarveError::WrongName));
    p = ok;
    p.first_lba = 4096; // overlaps super (never-write), aligned
    p.last_lba = 16383;
    kt_assert_eq!(case(p), Err(CarveError::OverlapsNeverWrite));
    p = ok;
    p.first_lba = 8192; // userdata extent exactly: still refused
    p.last_lba = 16383;
    kt_assert_eq!(case(p), Err(CarveError::OverlapsUserdata));
    p = ok;
    p.first_lba = 16385;
    kt_assert_eq!(case(p), Err(CarveError::Unaligned));
    p = ok;
    p.last_lba = 65535; // into backup-GPT reservation, aligned end
    kt_assert_eq!(case(p), Err(CarveError::OverlapsGpt));
    p = ok;
    p.last_lba = 67583; // aligned end past capacity
    kt_assert_eq!(case(p), Err(CarveError::PastCapacity));
    p = ok;
    p.last_lba = 18431; // 2048 LBAs < min
    kt_assert_eq!(case(p), Err(CarveError::TooSmall));
    // Second carve over an existing narf_rootfs refuses.
    kt_assert_eq!(
        validate_carve(&rebuilt, 65536, &ok).map(|_| ()),
        Err(CarveError::AlreadyExists)
    );
    TestResult::Pass
}
kernel_test_in!("drivers/storage/ufs", fixture_carve_proposal_matrix);
