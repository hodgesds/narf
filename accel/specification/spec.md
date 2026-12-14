# accel — Specification

> Status: **v0.1** (Stage 4 design draft).
>
> Subsystem for hardware accelerators (NPU, TPU, FPGA) in the NARF ecosystem.
> Optimized for zero-copy data flow between IO devices and compute engines.

## 1. Purpose & scope

**Owns:**
- The **Accelerator Trait** (`AccelDevice`) for heterogeneous compute.
- **Compute Capabilities** (`AccelCap<T, R>`) for memory-mapping and kernel submission.
- **Accelerator Registry** — discovery of NPU/FPGA resources.
- **P2P DMA Coordination** — directly wiring `narf-net` or `narf-storage` to `narf-accel`.

**Does NOT own:**
- High-level ML frameworks (TensorFlow/PyTorch) — these live in userspace.
- Compiler toolchains for FPGA bitstreams.
- GPU graphics (owned by `drivers/gpu`).

## 2. Design Principles

1. **Memory-First**: Accelerators are treated as first-class memory consumers.
2. **Cap-Gated Submission**: Submitting a compute graph requires a `ComputeCap`.
3. **Zero-Copy Chain**: Data flows from NIC → Accelerator → Storage without CPU interaction via **P2PDMA**.

## 3. Public Interface

### 3.1 Device Information

```rust
pub struct AccelInfo {
    pub id:          AccelId,
    pub kind:        AccelKind,           // Npu, Tpu, Fpga, Dsp
    pub memory_size: u64,
    pub compute_units: u32,
    pub features:    AccelFeatures,       // Bfloat16, Int8, AsyncQueue, etc.
}
```

### 3.2 Submission API

```rust
pub struct ComputeJob {
    pub graph_blob: Cap<DmaBuffer, Read>, // The model or bitstream
    pub inputs:     Vec<Cap<DmaBuffer, Read>>,
    pub outputs:    Vec<Cap<DmaBuffer, Write>>,
}

pub async fn submit(cap: &Cap<AccelDevice, Compute>, job: ComputeJob) -> Result<JobId, AccelError>;
pub async fn wait(cap: &Cap<AccelDevice, Read>, id: JobId) -> Result<(), AccelError>;
```

### 3.3 Intel NPU firmware admission

The built-in x86_64 Intel NPU driver reports PCI identity and buttress telemetry.
For Lunar Lake (40xx) and Panther Lake or Wildcat Lake (50xx), PCI probe opens the
firmware from the capability-gated registry. It tries
`intel/vpu/vpu_<generation>_v1.bin` first and tries the `_v0.0.bin` name if the
preferred name is absent. Include the vendor file in the initramfs so the registry
can admit it before PCI probing. The registry applies the build's firmware policy.

`IntelNpu::firmware` reports the chosen name, boot and JSM interface versions, and
checked NPU virtual ranges for boot parameters, the version page, and runtime
memory. Header admission rejects truncated images, unsupported formats, and
overlapping or out-of-window mappings. Telemetry remains available when the
image is absent or rejected.

### 3.4 Intel NPU runtime

The 40xx and 50xx runtime requires a per-device host IOMMU domain before it
enables bus mastering. Its private MMU maps the firmware, IPC buffers and job
queue into the NPU's global address space. An accelerator enters the registry
after the cold-boot ready message and OS scheduler doorbell registration.
Boot, MMU and IPC waits are bounded. A failed stop retains mapped DMA backing
when the host IOMMU cannot confirm that the requester is blocked.

`ComputeJob::graph_blob` is a precompiled NPU command buffer. Its virtual
address is `intel_npu::COMMAND_ADDRESS`. Inputs and outputs use
`INPUT_BASE + index * BUFFER_STRIDE` and `OUTPUT_BASE + index * BUFFER_STRIDE`.
The driver keeps one job in flight, maps its buffers in a separate NPU
context and holds their backing until firmware completion and MMU
invalidation. The caller consumes the terminal result with `wait` before
reusing the queue. Aborting a running job stops the accelerator.

Boot the MS-03 with `iommu.passthrough=0` to enable Intel VT-d per-device DMA
translation. An image running with identity DMA exposes telemetry and firmware
admission.

## 4. P2PDMA Integration

One of NARF's primary innovations is the ability to wire devices together.
`narf-accel` leverages `io/spec` §4 to establish P2P DMA:

```rust
pub fn wire_p2p(
    src: &Cap<NetIface, Rx>,
    dst: &Cap<AccelDevice, Write>,
) -> Result<P2PLink, IoError>;
```

This creates a dedicated Narf-Ring where the `NetIface` driver writes directly into the `AccelDevice`'s local memory or BAR.

## 5. Security & Isolation

- **Domain Isolation**: Accelerator drivers run in their own PKS/MTE domains.
- **Address Space Guard**: IOMMU/SMMU ensures accelerators only see memory they are granted via `DmaBuffer` caps.
- **Multi-Tenant**: Hardware with virtualization (SR-IOV) is exposed as multiple `AccelDevice` instances.

## 6. Stage Assignment

- **Stage 4**: Initial design and `narf-accel` crate skeleton.
- **Stage 5**: First driver (candidate: Intel NPU or generic FPGA wrapper).
- **Stage 6**: Full P2PDMA chain integration.

## 7. Dependencies

- **Consumes**: `drivers/`, `capabilities/`, `io/`, `ipc/`.
- **Provides to**: Userspace ML runtimes.
