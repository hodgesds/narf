// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-gpu-pci smokes — clean-room, sourced from VirtIO 1.2 §5.7.
//!
//! Stage 1: PCI match table contains both transitional ids
//!   (1AF4:1050 modern, 1AF4:1010 legacy).
//! Stage 2: VirtqueueLayout for controlq + cursorq — pure-data offsets
//!   (VirtIO 1.2 §3.2.1).
//! Stage 3: pure-data builders/decoders for the six 2D commands
//!   round-trip to byte-identical output (VirtIO 1.2 §5.7.6).

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{
    features_offer_virgl, programmed_scanout_mode, CTRL_Q_DEPTH, CTRL_Q_INDEX, CURSOR_Q_DEPTH,
    CURSOR_Q_INDEX, VIRTIO_GPU_F_VIRGL, VIRTIO_GPU_PCI_DEVICE, VIRTIO_GPU_PCI_DEVICE_LEGACY,
    VIRTIO_GPU_PCI_VENDOR,
};

/// GET_DISPLAY_INFO is sampled before boot's SET_SCANOUT. Even if the host
/// reports no old scanout, the successfully programmed boot resource is
/// active and DRM must not reject KWin's first plane-only TEST_ONLY commit as
/// an unflagged modeset.
fn smoke_virtio_gpu_pci_programmed_scanout_is_active() -> TestResult {
    let mode = programmed_scanout_mode(1280, 800);
    if (mode.width, mode.height, mode.enabled) != (1280, 800, true) {
        return TestResult::Fail("a programmed boot scanout was not cached as active");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_programmed_scanout_is_active
);

fn smoke_virtio_gpu_virgl_offer_detection() -> TestResult {
    let virgl = 1u64 << VIRTIO_GPU_F_VIRGL;
    if features_offer_virgl(0) {
        return TestResult::Fail("2D-only feature set reported VirGL");
    }
    if !features_offer_virgl(virgl) {
        return TestResult::Fail("VirGL feature offer was not detected");
    }
    if !features_offer_virgl(virgl | (1u64 << crate::VIRTIO_F_VERSION_1)) {
        return TestResult::Fail("transport feature masked the VirGL offer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_virgl_offer_detection
);

fn smoke_virtio_gpu_virgl_command_capacity() -> TestResult {
    // Direct Linux/CachyOS traces show these pre-resource screen-init streams
    // (NARF's former one-page staging buffer rejected all three), and Mesa
    // flushes a full VIRGL_MAX_CMDBUF_DWORDS = 64 Ki + 1024 dword buffer in one
    // SUBMIT_3D (NARF's former 64 KiB staging-buffer bound rejected it).
    for size in [4_136, 9_504, 18_412, ((64 * 1024) + 1024) * 4] {
        if !super::virgl_command_fits(size) {
            return TestResult::Fail("a Mesa VirGL command buffer does not fit");
        }
    }
    if super::virgl_command_fits(super::MAX_VIRGL_COMMAND_BYTES + 1) {
        return TestResult::Fail("VirGL command capacity has no upper bound");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_virgl_command_capacity
);

fn smoke_virtio_gpu_virgl_command_wire_shapes() -> TestResult {
    use super::cmd::{
        build_ctx_create, build_resource_create_3d, build_resource_create_blob, build_submit_3d,
        build_transfer_3d, read_hdr, MemEntry, ResourceCreate3D, Transfer3D, CTX_CREATE_LEN,
        RESOURCE_CREATE_3D_LEN, RESOURCE_CREATE_BLOB_HDR_LEN, SUBMIT_3D_PREFIX_LEN,
        TRANSFER_3D_LEN, VIRTIO_GPU_CMD_CTX_CREATE, VIRTIO_GPU_CMD_RESOURCE_CREATE_3D,
        VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB, VIRTIO_GPU_CMD_SUBMIT_3D,
        VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D,
    };

    let mut ctx = [0u8; CTX_CREATE_LEN];
    // context_init 6 selects the DRM native-context capset (low byte).
    build_ctx_create(&mut ctx, 7, 6, b"narf-virgl");
    if read_hdr(&ctx).cmd_type != VIRTIO_GPU_CMD_CTX_CREATE || read_hdr(&ctx).ctx_id != 7 {
        return TestResult::Fail("CTX_CREATE header");
    }
    if u32::from_le_bytes(ctx[24..28].try_into().unwrap()) != 10 || &ctx[32..42] != b"narf-virgl" {
        return TestResult::Fail("CTX_CREATE body");
    }
    if u32::from_le_bytes(ctx[28..32].try_into().unwrap()) != 6 {
        return TestResult::Fail("CTX_CREATE context_init");
    }

    let mut resource = [0u8; RESOURCE_CREATE_3D_LEN];
    build_resource_create_3d(
        &mut resource,
        ResourceCreate3D {
            resource_id: 9,
            target: 2,
            format: 3,
            bind: 4,
            width: 640,
            height: 480,
            depth: 1,
            array_size: 1,
            last_level: 0,
            nr_samples: 0,
            flags: 0,
        },
    );
    if read_hdr(&resource).cmd_type != VIRTIO_GPU_CMD_RESOURCE_CREATE_3D
        || read_hdr(&resource).ctx_id != 0
        || u32::from_le_bytes(resource[24..28].try_into().unwrap()) != 9
        || u32::from_le_bytes(resource[40..44].try_into().unwrap()) != 640
    {
        return TestResult::Fail("RESOURCE_CREATE_3D wire shape");
    }

    let commands = [0xA5u8; 12];
    let mut submit = [0u8; SUBMIT_3D_PREFIX_LEN + 12];
    build_submit_3d(&mut submit, 7, None, &commands);
    if read_hdr(&submit).cmd_type != VIRTIO_GPU_CMD_SUBMIT_3D
        || u32::from_le_bytes(submit[24..28].try_into().unwrap()) != commands.len() as u32
        || submit[SUBMIT_3D_PREFIX_LEN..] != commands
    {
        return TestResult::Fail("SUBMIT_3D wire shape");
    }

    let mut transfer = [0u8; TRANSFER_3D_LEN];
    build_transfer_3d(
        &mut transfer,
        VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D,
        7,
        Transfer3D {
            resource_id: 9,
            x: 1,
            y: 2,
            z: 3,
            width: 4,
            height: 5,
            depth: 6,
            offset: 0x1122_3344_5566_7788,
            level: 8,
            stride: 256,
            layer_stride: 4096,
        },
    );
    if read_hdr(&transfer).cmd_type != VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D
        || read_hdr(&transfer).ctx_id != 7
        || u64::from_le_bytes(transfer[48..56].try_into().unwrap()) != 0x1122_3344_5566_7788
        || u32::from_le_bytes(transfer[56..60].try_into().unwrap()) != 9
        || u32::from_le_bytes(transfer[68..72].try_into().unwrap()) != 4096
    {
        return TestResult::Fail("TRANSFER_FROM_HOST_3D wire shape");
    }

    // RESOURCE_CREATE_BLOB with one guest mem entry. Wire layout after the
    // 24-byte header: resource_id, blob_mem, blob_flags, nr_entries, blob_id
    // (u64), size (u64), then the {addr,len,pad} entry.
    let mut blob = [0u8; RESOURCE_CREATE_BLOB_HDR_LEN + 16];
    let n = build_resource_create_blob(
        &mut blob,
        1,           // ctx_id (host3d_guest)
        0x55,        // resource_id
        0x0003,      // blob_mem = HOST3D_GUEST
        0x0001,      // blob_flags = USE_MAPPABLE
        0xdead_beef, // blob_id
        0x2000,      // size
        &[MemEntry {
            addr: 0x1_0000,
            length: 0x2000,
        }],
    );
    if n != RESOURCE_CREATE_BLOB_HDR_LEN + 16
        || read_hdr(&blob).cmd_type != VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB
        || read_hdr(&blob).ctx_id != 1
        || u32::from_le_bytes(blob[24..28].try_into().unwrap()) != 0x55
        || u32::from_le_bytes(blob[28..32].try_into().unwrap()) != 0x0003
        || u32::from_le_bytes(blob[32..36].try_into().unwrap()) != 0x0001
        || u32::from_le_bytes(blob[36..40].try_into().unwrap()) != 1
        || u64::from_le_bytes(blob[40..48].try_into().unwrap()) != 0xdead_beef
        || u64::from_le_bytes(blob[48..56].try_into().unwrap()) != 0x2000
        || u64::from_le_bytes(blob[56..64].try_into().unwrap()) != 0x1_0000
        || u32::from_le_bytes(blob[64..68].try_into().unwrap()) != 0x2000
    {
        return TestResult::Fail("RESOURCE_CREATE_BLOB wire shape");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_virgl_command_wire_shapes
);

// ── Stage 1: PCI match table ───────────────────────────────────────

fn smoke_virtio_gpu_pci_match_table() -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    super::register_pci_driver();
    let registered = registered_pci_drivers();
    let want = [VIRTIO_GPU_PCI_DEVICE, VIRTIO_GPU_PCI_DEVICE_LEGACY];
    for did in want {
        let matched = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor: VIRTIO_GPU_PCI_VENDOR, device,
            } if device == did)
        });
        if !matched {
            return TestResult::Fail("virtio-gpu PCI match table missing a device id");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/gpu_pci", smoke_virtio_gpu_pci_match_table);

// ── Stage 2: virtqueue layout (controlq + cursorq) ─────────────────

fn smoke_virtio_gpu_pci_queue_layout() -> TestResult {
    use crate::queue::VirtqueueLayout;
    // controlq: idx 0, depth 16. VirtIO §3.2.1: desc=16*N, avail=6+2*N,
    // used 4-byte aligned with size 6+8*N.
    let Ok(ring) = narf_io::alloc_coherent(4096, narf_lib::id::DomainId::HOST) else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let base = ring.dma_addr().raw();
    let l = match VirtqueueLayout::new(CTRL_Q_DEPTH, &ring) {
        Some(l) => l,
        None => return TestResult::Fail("controlq layout returned None"),
    };
    if l.capacity() != CTRL_Q_DEPTH {
        return TestResult::Fail("controlq capacity");
    }
    if l.desc_table().raw() != base {
        return TestResult::Fail("controlq desc base");
    }
    let desc_size = 16u64 * CTRL_Q_DEPTH as u64;
    if l.avail_ring().raw() != base + desc_size {
        return TestResult::Fail("controlq avail offset");
    }
    let avail_end = l.avail_ring().raw() + 6 + 2 * CTRL_Q_DEPTH as u64;
    let used_expected = (avail_end + 3) & !3u64;
    if l.used_ring().raw() != used_expected {
        return TestResult::Fail("controlq used not 4-byte aligned");
    }
    // cursorq: idx 1, depth 4 — exercises the small-depth path.
    let l2 = match VirtqueueLayout::new(CURSOR_Q_DEPTH, &ring) {
        Some(l) => l,
        None => return TestResult::Fail("cursorq layout returned None"),
    };
    if l2.capacity() != CURSOR_Q_DEPTH {
        return TestResult::Fail("cursorq capacity");
    }
    if l2.avail_ring().raw() != base + 16 * CURSOR_Q_DEPTH as u64 {
        return TestResult::Fail("cursorq avail offset");
    }
    if (l2.used_ring().raw() & 3) != 0 {
        return TestResult::Fail("cursorq used not 4-byte aligned");
    }
    // Both queue indices must differ — driver-side invariant.
    if CTRL_Q_INDEX == CURSOR_Q_INDEX {
        return TestResult::Fail("queue indices collide");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/gpu_pci", smoke_virtio_gpu_pci_queue_layout);

// ── Stage 3: command builder round-trips (VirtIO §5.7.6) ───────────

fn smoke_virtio_gpu_pci_get_display_info_round_trip() -> TestResult {
    use super::cmd::{
        build_get_display_info, read_hdr, GET_DISPLAY_INFO_LEN, VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
    };
    let mut a = [0u8; GET_DISPLAY_INFO_LEN];
    let mut b = [0u8; GET_DISPLAY_INFO_LEN];
    build_get_display_info(&mut a);
    let h = read_hdr(&a);
    if h.cmd_type != VIRTIO_GPU_CMD_GET_DISPLAY_INFO {
        return TestResult::Fail("cmd_type mismatch");
    }
    if h.flags != 0 || h.fence_id != 0 || h.ctx_id != 0 {
        return TestResult::Fail("non-zero header tail");
    }
    build_get_display_info(&mut b);
    if a != b {
        return TestResult::Fail("get_display_info not deterministic");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_get_display_info_round_trip
);

fn smoke_virtio_gpu_pci_resource_create_2d_round_trip() -> TestResult {
    use super::cmd::{
        build_resource_create_2d, decode_resource_create_2d, ResourceCreate2D,
        RESOURCE_CREATE_2D_LEN,
    };
    let r = ResourceCreate2D {
        resource_id: 0xCAFE_BABE,
        format: 1, // B8G8R8X8_UNORM
        width: 1024,
        height: 768,
    };
    let mut buf = [0u8; RESOURCE_CREATE_2D_LEN];
    let mut buf2 = [0u8; RESOURCE_CREATE_2D_LEN];
    build_resource_create_2d(&mut buf, r);
    let decoded = decode_resource_create_2d(&buf);
    if decoded != r {
        return TestResult::Fail("resource_create_2d decode mismatch");
    }
    build_resource_create_2d(&mut buf2, decoded);
    if buf != buf2 {
        return TestResult::Fail("resource_create_2d round-trip not byte-identical");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_resource_create_2d_round_trip
);

fn smoke_virtio_gpu_pci_attach_backing_round_trip() -> TestResult {
    use super::cmd::{
        build_resource_attach_backing, decode_resource_attach_backing, AttachBacking,
        ATTACH_BACKING_LEN,
    };
    let a = AttachBacking {
        resource_id: 0x0000_0001,
        addr: 0xDEAD_BEEF_0000_1000,
        length: 4096,
    };
    let mut buf = [0u8; ATTACH_BACKING_LEN];
    let mut buf2 = [0u8; ATTACH_BACKING_LEN];
    build_resource_attach_backing(&mut buf, a);
    let decoded = decode_resource_attach_backing(&buf);
    if decoded != a {
        return TestResult::Fail("attach_backing decode mismatch");
    }
    // nr_entries field at offset 28 must be 1.
    if u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]) != 1 {
        return TestResult::Fail("attach_backing nr_entries != 1");
    }
    build_resource_attach_backing(&mut buf2, decoded);
    if buf != buf2 {
        return TestResult::Fail("attach_backing round-trip not byte-identical");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_attach_backing_round_trip
);

fn smoke_virtio_gpu_pci_attach_scatter_backing() -> TestResult {
    use super::cmd::{build_resource_attach_backing_entries, MemEntry};

    let entries = [
        MemEntry {
            addr: 0x1000,
            length: 4 * 1024 * 1024,
        },
        MemEntry {
            addr: 0x8000_0000,
            length: 4 * 1024 * 1024,
        },
        MemEntry {
            addr: 0x9000_0000,
            length: 512 * 1024,
        },
    ];
    let mut buf = [0u8; 24 + 8 + 3 * 16];
    let written = build_resource_attach_backing_entries(&mut buf, 0x44, &entries);
    if written != buf.len() {
        return TestResult::Fail("scatter attach length mismatch");
    }
    if u32::from_le_bytes(buf[24..28].try_into().unwrap_or_default()) != 0x44
        || u32::from_le_bytes(buf[28..32].try_into().unwrap_or_default()) != 3
    {
        return TestResult::Fail("scatter attach header mismatch");
    }
    for (index, expected) in entries.iter().enumerate() {
        let base = 32 + index * 16;
        let addr = u64::from_le_bytes(buf[base..base + 8].try_into().unwrap_or_default());
        let len = u32::from_le_bytes(buf[base + 8..base + 12].try_into().unwrap_or_default());
        let pad = u32::from_le_bytes(buf[base + 12..base + 16].try_into().unwrap_or_default());
        if addr != expected.addr || len != expected.length || pad != 0 {
            return TestResult::Fail("scatter attach entry mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_attach_scatter_backing
);

fn smoke_virtio_gpu_pci_set_scanout_round_trip() -> TestResult {
    use super::cmd::{build_set_scanout, decode_set_scanout, SetScanout, SET_SCANOUT_LEN};
    let s = SetScanout {
        x: 10,
        y: 20,
        width: 1280,
        height: 720,
        scanout_id: 0,
        resource_id: 1,
    };
    let mut buf = [0u8; SET_SCANOUT_LEN];
    let mut buf2 = [0u8; SET_SCANOUT_LEN];
    build_set_scanout(&mut buf, s);
    let decoded = decode_set_scanout(&buf);
    if decoded != s {
        return TestResult::Fail("set_scanout decode mismatch");
    }
    build_set_scanout(&mut buf2, decoded);
    if buf != buf2 {
        return TestResult::Fail("set_scanout round-trip not byte-identical");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_set_scanout_round_trip
);

fn smoke_virtio_gpu_pci_transfer_to_host_2d_round_trip() -> TestResult {
    use super::cmd::{
        build_transfer_to_host_2d, decode_transfer_to_host_2d, TransferToHost2D,
        TRANSFER_TO_HOST_2D_LEN,
    };
    let t = TransferToHost2D {
        x: 0,
        y: 0,
        width: 32,
        height: 32,
        offset: 0,
        resource_id: 1,
    };
    let mut buf = [0u8; TRANSFER_TO_HOST_2D_LEN];
    let mut buf2 = [0u8; TRANSFER_TO_HOST_2D_LEN];
    build_transfer_to_host_2d(&mut buf, t);
    let decoded = decode_transfer_to_host_2d(&buf);
    if decoded != t {
        return TestResult::Fail("transfer_to_host_2d decode mismatch");
    }
    build_transfer_to_host_2d(&mut buf2, decoded);
    if buf != buf2 {
        return TestResult::Fail("transfer_to_host_2d round-trip not byte-identical");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_transfer_to_host_2d_round_trip
);

fn smoke_virtio_gpu_pci_resource_flush_round_trip() -> TestResult {
    use super::cmd::{
        build_resource_flush, decode_resource_flush, ResourceFlush, RESOURCE_FLUSH_LEN,
    };
    let r = ResourceFlush {
        x: 0,
        y: 0,
        width: 32,
        height: 32,
        resource_id: 1,
    };
    let mut buf = [0u8; RESOURCE_FLUSH_LEN];
    let mut buf2 = [0u8; RESOURCE_FLUSH_LEN];
    build_resource_flush(&mut buf, r);
    let decoded = decode_resource_flush(&buf);
    if decoded != r {
        return TestResult::Fail("resource_flush decode mismatch");
    }
    build_resource_flush(&mut buf2, decoded);
    if buf != buf2 {
        return TestResult::Fail("resource_flush round-trip not byte-identical");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_resource_flush_round_trip
);

fn smoke_virtio_gpu_pci_live_paint_pattern() -> TestResult {
    use crate::gpu_pci;
    if !gpu_pci::is_probed() {
        return TestResult::Skip("no virtio-gpu-pci device on this run");
    }
    // The device's request gate guards concurrent submitters; no
    // global lock is held across the round-trips.
    let Some(c) = gpu_pci::probed_device() else {
        return TestResult::Skip("controller missing");
    };
    match c.init_scanout().and_then(|()| c.paint_test_pattern()) {
        Ok(()) => TestResult::Pass,
        Err(_) => TestResult::Fail("paint_test_pattern failed"),
    }
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_pci_live_paint_pattern
);

/// Regression (kwin black-screen freeze): a `flush()` re-entered on the CPU
/// already inside a `submit()` must SKIP, not deadlock. `submit()` ticks
/// `sleep_pumps` while holding `req_gate`; the FB cursor pump paints via
/// `fb.flush()` → `gpu_pci::flush()`, which would re-acquire the gate that CPU
/// already holds and spin forever — wedging the compositor's first SETCRTC
/// present on a black screen. See `gpu_pci::flush`.
fn smoke_virtio_gpu_flush_reentrancy_skips_not_deadlocks() -> TestResult {
    use crate::gpu_pci;
    use core::sync::atomic::Ordering;

    // Pure predicate: same CPU = re-entrant (skip); a free gate or another
    // CPU's submit is not.
    if !gpu_pci::flush_would_reenter(0, 0) {
        return TestResult::Fail("same-CPU flush must be detected as re-entrant");
    }
    if gpu_pci::flush_would_reenter(usize::MAX, 0) {
        return TestResult::Fail("no active submit must not read as re-entrant");
    }
    if gpu_pci::flush_would_reenter(1, 0) {
        return TestResult::Fail("another CPU's submit must not read as re-entrant");
    }

    // Live: on a real device, mark THIS cpu as submitting AND hold the gate as
    // the outer submit would, then call flush(). Pre-fix this re-acquires the
    // held gate and spins forever (the test hangs → the deadlock is back);
    // post-fix it returns Ok immediately.
    let Some(c) = gpu_pci::probed_device() else {
        return TestResult::Skip("no virtio-gpu-pci device on this run");
    };
    let prev = c
        .req_gate_submit_cpu
        .swap(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
    c.req_gate.store(true, Ordering::Release); // outer submit holds the gate
    let r = c.flush(); // MUST NOT block on the gate this "cpu" already holds
    c.req_gate.store(false, Ordering::Release);
    c.req_gate_submit_cpu.store(prev, Ordering::Relaxed);
    match r {
        Ok(()) => TestResult::Pass,
        Err(_) => TestResult::Fail("re-entrant flush should skip with Ok, not error"),
    }
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_flush_reentrancy_skips_not_deadlocks
);

fn smoke_virtio_gpu_submission_fences_are_independent() -> TestResult {
    let first = super::SubmittedFence::new(5);
    let second = super::SubmittedFence::new(9);
    if first.id() != 5 || second.id() != 9 || first.is_signalled() || second.is_signalled() {
        return TestResult::Fail("fresh submission fence state");
    }
    // Native-context rings may retire globally out of id order. Signalling a
    // later id must not falsely complete an unrelated earlier-ring fence.
    second.signal();
    if !second.is_signalled() || first.is_signalled() {
        return TestResult::Fail("out-of-order fence signalling leaked across submissions");
    }
    first.signal();
    first.signal(); // idempotent, like dma_fence_signal
    if !first.is_signalled() {
        return TestResult::Fail("submission fence did not signal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_submission_fences_are_independent
);

fn smoke_virtio_gpu_fenced_submit_3d_wire_shape() -> TestResult {
    use super::cmd::{
        build_submit_3d_fenced, read_hdr, SUBMIT_3D_PREFIX_LEN, VIRTIO_GPU_CMD_SUBMIT_3D,
        VIRTIO_GPU_FLAG_FENCE, VIRTIO_GPU_FLAG_INFO_RING_IDX,
    };
    let commands = [0x5Au8; 8];
    let mut submit = [0u8; SUBMIT_3D_PREFIX_LEN + 8];
    build_submit_3d_fenced(&mut submit, 7, Some(2), 0x1122_3344_5566_7788, &commands);
    let hdr = read_hdr(&submit);
    if hdr.cmd_type != VIRTIO_GPU_CMD_SUBMIT_3D || hdr.ctx_id != 7 {
        return TestResult::Fail("fenced SUBMIT_3D header");
    }
    // FENCE and INFO_RING_IDX must compose; ring byte lives at offset 20.
    if hdr.flags != VIRTIO_GPU_FLAG_FENCE | VIRTIO_GPU_FLAG_INFO_RING_IDX {
        return TestResult::Fail("fenced SUBMIT_3D flags");
    }
    if hdr.fence_id != 0x1122_3344_5566_7788 || submit[20] != 2 {
        return TestResult::Fail("fenced SUBMIT_3D fence_id / ring byte");
    }
    if submit[SUBMIT_3D_PREFIX_LEN..] != commands {
        return TestResult::Fail("fenced SUBMIT_3D payload");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_fenced_submit_3d_wire_shape
);

fn smoke_virtio_gpu_live_fenced_submit_signals() -> TestResult {
    use crate::gpu_pci;
    // The ktest QEMU config runs a 2D-only virtio-gpu; the fenced 3D path
    // needs a live virgl host renderer.
    let Some(dev) = gpu_pci::probed_device().filter(|d| d.virgl_enabled()) else {
        return TestResult::Skip("no virgl-capable virtio-gpu on this run");
    };
    // Private high context id: the DRM bridge's per-open ids count up from 1.
    const TEST_CTX_ID: u32 = 0xFFF0;
    if dev.create_context(TEST_CTX_ID, 0).is_err() {
        return TestResult::Fail("CTX_CREATE for fence smoke failed");
    }
    // An empty stream is a valid no-op submission (EXECBUFFER allows size 0).
    let first = match dev.submit_virgl_fenced(TEST_CTX_ID, None, &[]) {
        Ok(fence_id) => fence_id,
        Err(_) => return TestResult::Fail("first fenced submit failed"),
    };
    let second = match dev.submit_virgl_fenced(TEST_CTX_ID, None, &[]) {
        Ok(fence_id) => fence_id,
        Err(_) => return TestResult::Fail("second fenced submit failed"),
    };
    if second.id() <= first.id() {
        return TestResult::Fail("fence ids must be strictly increasing");
    }
    if !dev.wait_fence(&second, 5_000) {
        return TestResult::Fail("fenced submission did not signal within 5 s");
    }
    // In-order controlq: the later fence signalling implies the earlier one.
    if !dev.fence_signalled(&first) {
        return TestResult::Fail("earlier fence unsignalled after later fence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_live_fenced_submit_signals
);

fn smoke_virtio_gpu_capset_info_round_trip() -> TestResult {
    use super::cmd::{
        build_get_capset_info, read_capset_info, read_hdr, CapsetInfo, GET_CAPSET_INFO_LEN,
        RESP_CAPSET_INFO_LEN, VIRTIO_GPU_CMD_GET_CAPSET_INFO,
    };
    // Request encodes the command type + capset_index (VirtIO 1.2 §5.7.6).
    let mut req = [0u8; GET_CAPSET_INFO_LEN];
    build_get_capset_info(&mut req, 3);
    if read_hdr(&req).cmd_type != VIRTIO_GPU_CMD_GET_CAPSET_INFO {
        return TestResult::Fail("GET_CAPSET_INFO header type mismatch");
    }
    if u32::from_le_bytes([req[24], req[25], req[26], req[27]]) != 3 {
        return TestResult::Fail("GET_CAPSET_INFO capset_index not encoded at offset 24");
    }
    // Response body: capset_id, max_version, max_size after the 24-byte header.
    let mut resp = [0u8; RESP_CAPSET_INFO_LEN];
    resp[24..28].copy_from_slice(&2u32.to_le_bytes());
    resp[28..32].copy_from_slice(&2u32.to_le_bytes());
    resp[32..36].copy_from_slice(&1408u32.to_le_bytes());
    let info = read_capset_info(&resp);
    if info
        != (CapsetInfo {
            capset_id: 2,
            capset_max_version: 2,
            capset_max_size: 1408,
        })
    {
        return TestResult::Fail("capset-info response decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/gpu_pci",
    smoke_virtio_gpu_capset_info_round_trip
);
