# Panther (GS201) Samsung SysMMU / DMA policy — design (#5680)

Status: **design for Daniel's call**, 2026-12-30. Parent tracker #5676
(Pixel 7 desktop programme, tiers D0 console → D3 GPU desktop). This
document records the full Devicetree inventory, the audit of NARF's
existing DMA/IOMMU seam, the proposed per-device policy with labelled
time-boxed exceptions, and the driver slices that follow from it. It
changes no code and weakens no posture by itself: until a slice below
lands, a GS201 DMA device on NARF either attaches to a translating
domain or does not DMA, exactly as today.

Evidence classes, separated throughout:

- **[image]** parsed from the M0 factory-image DT artifacts
  (`vendor_kernel_boot` DTB, three concatenated FDTs: a0
  `soc_id 0x9855000`, b0 `0x9855001`, B0_IPOP variant; panther MP
  overlay dtbo entry 22, id `0x30406`). Inventory below is the b0 FDT;
  a0 and B0_IPOP carry the same SysMMU counts (29 + 2 + 9, §1) and the
  MP overlay adds no SysMMU node and no `iommus` consumer **[image]**.
- **[tree]** inspected on NARF `origin/main` `391307c3cf`.
- **[source]** external claim, cited inline.
- **[unknown]** not established; do not assume, do not invent
  registers. No device was touched for this design.

## 0. Decision summary (proposed; Daniel-call items in §8)

1. **Fail-closed is the default and stays the default.** NARF already
   defaults to translated DMA with passthrough as an explicit opt-in
   and `IommuMode::Blocked` when no backend comes up **[tree:
   `io/src/iommu.rs`, `io/src/iommu_default_policy.rs`, #4014]**.
   Panther does not get a board-level exemption from that polarity.
2. **One DMA domain seam for every master.** Drivers never see or
   program a raw physical address. Every DMA buffer is obtained
   through `DmaDevice` (`bus::dma::configure*` →
   `narf_io::DmaDevice`) and carries either an IOVA in the device's
   domain or an address inside an explicitly granted restricted pool
   (§4). The policy that decides which is a single enum, default
   `Deny` (§5).
3. **SysMMU translation is mandatory** before: UFS writes (D2 rootfs),
   PCIe/BCM4389 Wi-Fi (D2), DECON KMS scanout beyond the pinned
   simplefb carveout (D2/D3), and any D4 accelerator (AoC, MFC, G2D,
   camera ISP, TPU/GXP). GPU (Mali-G710, D3) is mandatory-translation
   through the GPU's own MMU, which is a different unit (§3).
4. **Two labelled, time-boxed bypass-risk exceptions**, each with a
   sunset gate (§6): DWC3 gadget on a restricted pool for D0/D1 only
   (the DT gives DWC3 no SysMMU at all **[image]**, so there is
   nothing to attach to — the exception is about *whether gadget DMA
   may run untranslated*, not about skipping an available unit), and
   the bootloader simplefb pinned carveout for D0–D1 (CPU-written,
   no device DMA programmed by NARF). A restricted pool without
   SysMMU enforcement is **hygiene, not isolation**: it bounds where a
   well-behaved driver points the device; it does not stop a buggy or
   hostile device writing anywhere in RAM. Every exception is
   labelled bypass-risk in code, boot log, and this table.
5. **No silent bypass, ever.** A device whose policy is `Deny`, whose
   SysMMU units are unprobed, or whose power domain/clocks are not
   owned fails probe cleanly (`IoError::NotMapped`, the existing
   refusal) instead of DMAing identity. `iommu=pt` remains the only
   global identity escape, by name on the command line **[tree]**,
   and is never baked into a panther image.

## 1. DT inventory: every SysMMU node **[image]**

29 × `samsung,sysmmu-v8` + 2 × `samsung,pcie-sysmmu`, each
`reg = <base 0x10000>`, `#iommu-cells = <0>` (the phandle alone
identifies the unit; there is no stream-ID cell), `qos = <0xf>`, no
`clocks` property, and — except ASOC and the two PCIe units — a
`power-domains` phandle into an `samsung,exynos-pd` node. The v8
nodes carry vendor properties (`port-name`, `sysmmu,secure-irq`,
`sysmmu,secure_base`, `sysmmu,default_tlb`, `sysmmu,tlb_property`,
some `sysmmu,async-fault`, some `sysmmu,no-s2pf`, DPU nodes
`panic-action`); their semantics are **[unknown]** beyond their
names and are not guessed here. `status` is absent on all v8 nodes
(DT default: enabled) and `okay` on both PCIe units. Interrupt
specifiers are `<0 SPI 4>` pairs (level-high) on v8 nodes, a single
SPI on PCIe units; SPI numbers below are as written in the DT.

| Node | `port-name` | SPIs | Power domain |
|---|---|---|---|
| `sysmmu@1A090000` | ASOC | 0x76, 0x77 | — (none in DT) |
| `sysmmu@1CA40000` | BO | 0x93, 0x94 | `pd-bo@18062880` |
| `sysmmu@1A510000` | CSIS0 | 0xdc, 0xdd | `pd-csis@18062400` |
| `sysmmu@1A540000` | CSIS1 | 0xe7, 0xe8 | `pd-csis` |
| `sysmmu@1B080000` | DNS | 0x101, 0x102 | `pd-dns@18062500` |
| `sysmmu@1C100000` | DPU L0/L1 | 0x118, 0x119 | `pd-dpu@18062200` |
| `sysmmu@1C110000` | DPU L2/L3 | 0x11b, 0x11c | `pd-dpu` |
| `sysmmu@1C120000` | DPU L4/L5/W | 0x11e, 0x11f | `pd-dpu` |
| `sysmmu@1C660000` | G2D0 | 0x139, 0x13b | `pd-g2d@18062300` |
| `sysmmu@1C690000` | G2D1 | 0x13c, 0x13e | `pd-g2d` |
| `sysmmu@1C710000` | JPEG | 0x13f, 0x141 | `pd-g2d` |
| `sysmmu@1A880000` | G3AA | 0x145, 0x146 | `pd-g3aa@18062580` |
| `sysmmu@1D0A0000` | GDC0 | 0x162, 0x163 | `pd-gdc@18062780` |
| `sysmmu@1D0D0000` | GDC1 | 0x165, 0x166 | `pd-gdc` |
| `sysmmu@1D100000` | SCSC | 0x168, 0x169 | `pd-gdc` |
| `sysmmu@1AD00000` | IPP | 0x1d6, 0x1d7 | `pd-ipp@18062600` |
| `sysmmu@1B780000` | ITSC | 0x1ef, 0x1f0 | `pd-mcsc@18062700` |
| `sysmmu@1B7B0000` | MCSC | 0x1f2, 0x1f3 | `pd-mcsc` |
| `sysmmu@1B7E0000` | MCSC | 0x1f5, 0x1f6 | `pd-mcsc` |
| `sysmmu@1C870000` | MFC0 | 0x1fb, 0x1fc | `pd-mfc@18062380` |
| `sysmmu@1C8A0000` | MFC1 | 0x1fe, 0x1ff | `pd-mfc` |
| `sysmmu@1BC70000` | TNR0 | 0x2c3, 0x2c4 | `pd-tnr@18062800` |
| `sysmmu@1BCA0000` | TNR1 | 0x2c6, 0x2c7 | `pd-tnr` |
| `sysmmu@1BCD0000` | TNR2 | 0x2c9, 0x2ca | `pd-tnr` |
| `sysmmu@1BD00000` | TNR3 | 0x2cc, 0x2cd | `pd-tnr` |
| `sysmmu@1BD30000` | TNR4 | 0x2cf, 0x2d0 | `pd-tnr` |
| `sysmmu@1CC40000` | TPU | 0x2e5, 0x2e6 | `pd-tpu@18062900` |
| `sysmmu@25A50000` | AUR_IDMA | 0x88, 0x8a | `pd-aur@18062980` |
| `sysmmu@25A80000` | AUR_INST_DATA | 0x89, 0x8b | `pd-aur` |
| `sysmmu@11860000` (`samsung,pcie-sysmmu`) | PCIe_CH0 | 0x196 | — (none in DT) |
| `sysmmu@145C0000` (`samsung,pcie-sysmmu`) | PCIe_CH1 | 0x1be | — (none in DT) |

Plus 9 × `samsung,sysmmu-group` phandle-only nodes
(`iommu_group_dpu/isp/bo/mfc/aoc/g2d/smfc/tpu/aur`): consumers name
their group with `samsung,iommu-group` (§2). The group is the vendor
driver's unit of shared translation state **[source: the sysmmu-v8
RFC driver ships `samsung-iommu-group.c` alongside
`samsung-iommu.c`, §7]**; NARF treats a group as one DMA domain
whose page table is programmed into every member unit (§5).

Two structural facts drive the whole design:

- **Many units, one consumer each, several units per consumer.**
  This is the classic Exynos shape: "System MMUs are in many to one
  relation with peripheral devices… one System MMU can handle
  transactions from only one peripheral device" **[source: Linux
  `Documentation/devicetree/bindings/iommu/samsung,sysmmu.yaml`,
  §7]**. There is no shared stream-ID space to arbitrate; the unit
  *is* the requester identity.
- **The units live in their consumer's power domain** (DPU units in
  `pd-dpu`, MFC units in `pd-mfc`, …) and have no DT clocks. A
  SysMMU register must therefore never be touched while its domain
  is off, and attach/detach ordering is a power-domain contract
  with #5679, not a detail (§5.4). Whether the bootloader leaves
  these domains on is **[unknown]** until M1 dumps state on device.

## 2. DT inventory: every `iommus` consumer **[image]**

23 nodes carry `iommus` (all `#iommu-cells = <0>`, so each entry is
a bare phandle). Grouped by `samsung,iommu-group`:

| Group | Consumer (compatible, status) | Units |
|---|---|---|
| dpu | `drmdecon@1C240000` (`samsung,exynos-decon`) | DPU L0/L1, L2/L3, L4/L5/W |
| dpu | `drmdecon@1C241000` (`samsung,exynos-decon`, **disabled**) | same three |
| dpu | `drmdecon@1C242000` (`samsung,exynos-decon`) | same three |
| aoc | `aoc@19000000` (`google,aoc`) | ASOC |
| tpu | `janeiro@1CE00000` (`google,darwinn`, okay) | TPU |
| aur | `gxp@25C00000` (`google,gxp`) | AUR_IDMA, AUR_INST_DATA |
| isp | `lwis_csi@1A440000` (`google,lwis-ioreg-device`) | CSIS0, CSIS1 |
| isp | `lwis_pdp@1AA40000` | CSIS1, IPP, G3AA |
| isp | `lwis_ipp@1AC40000` | IPP |
| isp | `lwis_gtnr_align@1AC80000` | IPP, DNS |
| isp | `lwis_gtnr_merge@1BC40000` | TNR0–TNR4 |
| isp | `lwis_g3aa@1A840000` | G3AA |
| isp | `lwis_itp@1B450000` | DNS, ITSC |
| isp | `lwis_mcsc@1B760000` | MCSC ×2 |
| isp | `lwis_scsc@1D080000` | SCSC |
| isp | `lwis_gdc@1D040000` | GDC0 |
| isp | `lwis_gdc@1D060000` | GDC1 |
| isp | `lwis_votf@1A4E0000` | 15 units (GDC0/1, SCSC, IPP, DNS, ITSC, MCSC×2, TNR0–4, CSIS0/1) |
| bo | `bigocean@1CB00000` (`google,bigocean`, okay) | BO |
| mfc | `mfc` + `mfc/MFC-0` (`samsung,exynos-mfc[-core]`) | MFC0, MFC1 |
| smfc | `smfc@1C700000` (`samsung,exynos8890-jpeg`, `dma-coherent`) | JPEG |
| g2d | `g2d@1C640000` (`samsung,gs201-g2d`) | G2D0, G2D1 |

Every one of the 29 v8 units is claimed by at least one consumer;
no v8 unit is orphaned, and no consumer references a unit outside
the table in §1 **[image]**. Note the ISP group shares units across
consumers (IPP serves four lwis nodes; `lwis_votf` spans 15 units):
within a group, consumers cannot be given independent domains
without splitting units the DT says are shared — one group, one
domain (§5.2). Camera/ISP, MFC, G2D, TPU/GXP, AoC are all D4 or
out-of-programme; the only D0–D3 consumer in this table is DECON.

## 3. The key DMA devices with **no** `iommus` **[image]**

This is where the policy actually bites. The desktop-critical DMA
masters mostly have no SysMMU in the DT at all:

| Device | DT facts **[image]** | Translation available |
|---|---|---|
| DWC3 USB `usb@11210000/dwc3` (`synopsys,dwc3`, parent `samsung,exynos9-dwusb` okay) | `dr_mode = "peripheral"`, `memory-region` → `xhci_dma@97000000` (`shared-dma-pool`, `no-map`, 4 MiB), no `iommus`, no `dma-coherent` | **None in DT.** Stock confines it by convention to the 4 MiB pool. |
| UFS `ufs@14700000` (`samsung,exynos-ufs`) | `dma-coherent`, `fmp-id = <0>`, `smu-id = <0>`, `gsa-device`, no `iommus` | **None in DT.** The fmp/smu/gsa properties point at a secure-side storage-protection path whose semantics are **[unknown]**; they are not an AP-visible IOMMU NARF can program from this evidence. |
| PCIe RC ×2 `pcie@11920000` (ch0), `pcie@14520000` (ch1) (`samsung,exynos-pcie-rc`, both **disabled** in base DT; overlay/board enablement is #5689's to establish) | `use-sysmmu` flag present on both, `use-secure-atu`, `separated-msi`; no `iommus` on the RC nodes | **Dedicated `samsung,pcie-sysmmu` unit per channel** (`11860000` CH0, `145C0000` CH1, both `status = okay`, `use-map-once`, `hsi-block-num`, `pcie-vid-num`) **[image]**. Association RC↔unit is by channel naming/flags, not by phandle — the binding is vendor **[unknown]** in detail. Which channel carries BCM4389 Wi-Fi is **[unknown]** from the base DT (programme doc says gs201-pcie @ `14520000` **[source]**). |
| Mali GPU `mali@28000000` (`arm,malit6xx`, `reg 0x28000000+0x480000`) | Interrupts named JOB / **MMU** / GPU, two power domains, no `iommus` | **GPU-internal MMU** (the MMU interrupt is in the DT **[image]**; Panthor-class drivers program per-context GPU page tables **[source: programme doc §2]**). Not a SysMMU; policy is "no GPU job without GPU-MMU translation", enforced in #5692, not here. |
| DECON scanout (above) | 3 DPU units, group dpu | SysMMU available; required for KMS (§4). Simplefb carveout is separate (bootloader-programmed, §6). |
| Modem, camera ISP pipeline beyond §2, AoC | reserved-memory regions, group consumers | Out of D0–D3 (programme scope); policy `Deny`, units left unprobed/powered as bootloader left them. |

Reserved-memory pools relevant to DMA **[image]**:
`xhci_dma@97000000+0x400000` (no-map shared-dma-pool, DWC3's),
plus reusable shared-dma-pools `vstream` 72 MiB, `vframe` 512 MiB,
`vscaler` 52 MiB (video/camera class, dynamic alloc-ranges) and
no-map secure/firmware regions (`gsa`, `aoc`, `tpu_fw`, `abl`,
ramoops, logs) that no DMA policy may hand out. NARF's existing
pool machinery already refuses pools intersecting System RAM and
fails non-coherent devices closed without a pool **[tree:
`io/src/coherent_pool.rs`, `bus/src/dma.rs`]** — the DWC3 pool fits
that machinery as-is; what it does not provide is enforcement.

## 4. Per-device policy by tier (proposed)

`Policy` values are defined in §5.1. "Mandatory" means the tier
gate does not pass without it; it does not mean the driver exists.

| Device | D0 | D1 | D2 | D3 | Policy |
|---|---|---|---|---|---|
| DWC3 gadget (ACM/NCM) | restricted pool, bypass-risk | restricted pool, bypass-risk | restricted pool until/unless a translation path is proven; host mode re-opens the call (§8) | same | `RestrictedPool` exception, sunset §6 |
| Simplefb console/desktop | pinned carveout | pinned carveout | replaced by DECON KMS | — | `PinnedCarveout` exception, sunset §6 |
| DECON KMS scanout | — | — | SysMMU mandatory | SysMMU mandatory | `Translated` (group dpu, 3 units) |
| UFS | no DMA (not probed) | no DMA | **writes mandatory-gated**: no rootfs write until §8 call 2 is resolved; read-only probe only under the same exception discipline as DWC3 if Daniel approves | same | `Deny` until call; then `Translated` if a path exists, else labelled exception or no-write |
| PCIe host + BCM4389 Wi-Fi | — | — | SysMMU mandatory (pcie-sysmmu per channel) | mandatory | `Translated`; no Wi-Fi association on identity DMA |
| Mali-G710 GPU | — | — | — | GPU-MMU mandatory (own unit) | `Translated` via #5692; SysMMU N/A |
| Touch/buttons/MAX77759/thermal | no DMA masters (I2C/SPI/GPIO) | same | same | same | N/A; `Deny` by construction |
| AoC, MFC, G2D, JPEG, ISP/camera, TPU/GXP, modem | not probed | not probed | not probed | not probed | `Deny`; D4 lanes re-open per device with `Translated` as the only non-exception option |

Rationale for the two hard lines:

- **Wi-Fi/PCIe**: BCM4389 firmware is a programmable DMA master
  behind a general-purpose bus; the hardware provides a dedicated
  translation unit per channel **[image]**. Running it identity
  because the driver is easier would be exactly the silent posture
  weakening #5680 forbids. If pcie-sysmmu programming proves
  undocumented beyond vendor source, D2 Wi-Fi waits or Daniel
  explicitly re-opens the call — it does not slip in as a pool.
- **UFS writes**: a storage controller with untranslated DMA can
  corrupt any RAM, and the rootfs is where persistence lives. But
  the DT offers no AP-programmable unit **[image]**, so "mandatory
  SysMMU" cannot be satisfied by wishing; §8 call 2 puts the real
  options (secure-side path investigation, labelled pool exception
  with write gating, or read-only rootfs) to Daniel with a lean.

## 5. The seam: what exists, what's missing, what to build

### 5.1 Existing seam **[tree]**

- `io/src/iommu.rs`: `IommuMode::{Disabled, Identity, PerDomain,
  Blocked}`, fail-closed `Blocked`, `block_unattached` contract
  ("attach is what grants DMA"), strict unmap (clear PTEs → IOTLB
  invalidation + completion → free IOVA), `IommuHw` trait
  (`attach/detach/block_unattached/flush_iotlb/sync_map/
  direct_mappings/reserved_ranges`), `PageTableFormat::{AmdV1,
  VtdSecondStage, ArmS2, Virtio}`, 48-bit/4-level domain tables,
  MSI doorbell direct-mapping. Backends: AMD-Vi, VT-d, Arm SMMUv3
  (`io/src/smmuv3.rs`, stage-2, DT + IORT discovery), virtio-iommu.
- `io/src/coherent_pool.rs`: `DmaDevice` (coherence, device/default
  pools, optional `IommuDomain`, masks), `dma_alloc_coherent`,
  streaming map/unmap with direction permissions. A buffer's
  published address is checked against the device's domain/mask
  (`can_access_buffer`); identity addresses are only valid when
  `identity_dma_allowed()` or under the backend bring-up claim.
- `bus/src/dma.rs`: `configure` (PCI), `configure_platform`
  (stream-ID masters), `platform_from_dt` (exact DT node; today
  accepts only `arm,smmu-v3` with `#iommu-cells = <1>` and a single
  8-byte `iommus` specifier, everything else fails closed under
  translation), `pci_from_dt`. Explicitly: "There is deliberately
  no trusted-device exemption list: under translation a device
  either attaches to a domain or does not DMA." **[tree]**
- `firmware/fdt/src/dma.rs`: coherence + `shared-dma-pool`
  discovery. `bus/src/smmu_dt.rs`: `arm,smmu-v3` DT discovery only.
- Protection domains (`DomainId`, PKS/PCID/MTE slab keying) are a
  CPU-side mechanism; `DmaDevice::alloc_coherent(len, domain)`
  labels the CPU allocation, not the requester **[tree]**. The two
  "domain" concepts must not be conflated in GS201 code or docs:
  this design's domains are IOMMU DMA domains.

### 5.2 Gaps for GS201 (the actual work)

1. **Requester identity.** `IommuHw::attach` keys on `Bdf` (u16).
   SysMMU requesters are units/groups with `#iommu-cells = <0>` —
   no stream ID exists to squeeze into a Bdf honestly.
   `configure_platform`'s stream-ID fiction must not be reused for
   SysMMU. Needed: a requester key that can name (a) PCI BDF,
   (b) SMMUv3 stream, (c) SysMMU group (set of unit bases), without
   changing PCI/SMMUv3 behaviour.
2. **Many units, one domain.** One backend instance today
   (`BACKEND: Option<&'static dyn IommuHw>`, first SMMUv3 unit
   driven). GS201 needs 31 units in 9 groups + 2 PCIe units, each
   group programming the same domain table into its units, fault
   IRQs per unit, power-domain-gated register access. Needed:
   multi-unit backend registration; `block_unattached` must cover
   every registered unit, including units whose consumer is never
   probed (they must not be left translating under bootloader
   tables — inherited-translation audit exists for x86 **[tree]**;
   GS201 equivalent is part of slice 1, §9).
3. **Page-table format.** No SysMMU format in `PageTableFormat`,
   and the domain geometry is fixed 4-level/48-bit. The vendor
   sysmmu-v8 format is **not** the mainline exynos-iommu format:
   mainline `drivers/iommu/exynos-iommu.c` drives the older
   `samsung,exynos-sysmmu` (ARMv7-format tables, 32-bit IOVA)
   **[source, §7]**, while `samsung,sysmmu-v8` exists only in the
   downstream GS101/GS201-class kernel and a 2022 RFC that did not
   land as-is **[source, §7]**. Register layout, PTE format, TLB
   invalidation, fault reporting, and the `sysmmu,*` DT properties
   must be taken from that vendor/RFC source and cited per fact in
   the driver slice — never invented, never assumed from
   exynos-iommu. IOVA width and levels are **[unknown]** until then;
   the seam must not hard-code 48-bit for this backend
   (`IommuHw::iova_bits` already exists **[tree]**; table geometry
   is the gap).
4. **DT discovery.** `platform_from_dt` must learn multi-phandle
   `iommus` with `#iommu-cells = <0>`, `samsung,iommu-group`, and
   provider validation for `samsung,sysmmu-v8` /
   `samsung,pcie-sysmmu` — failing closed on anything unrecognised,
   as today. PCIe RC↔pcie-sysmmu association has no phandle
   **[image]**; discovery must encode the channel pairing
   explicitly and refuse ambiguous trees.
5. **Policy enum.** Today policy is global (`IommuPolicy::
   Translated/Passthrough/Off` + mode). GS201 needs per-device
   policy because the DT itself is per-device: some masters have
   units, some have pools, some have neither. Proposed, in
   `narf_io` beside `IommuPolicy`, default `Deny`:

   ```rust
   pub enum DmaPolicy {
       /// No DMA. Probe fails / device not started. (Default.)
       Deny,
       /// DMA only through an attached translating domain
       /// (SysMMU group, pcie-sysmmu, SMMUv3, AMD-Vi, VT-d).
       Translated,
       /// DMA only from a named restricted pool, untranslated.
       /// Bypass-risk exception: requires a sunset gate (§6),
       /// boot-log labelling, and a Daniel-call record.
       RestrictedPool { pool: PoolId, sunset: SunsetGate },
       /// CPU-written pinned carveout; NARF programs no device DMA.
       /// Bypass-risk exception (bootloader state trusted as-is).
       PinnedCarveout { sunset: SunsetGate },
   }
   ```

   `RestrictedPool`/`PinnedCarveout` are not constructible from DT
   alone and not selectable by a driver: they are granted by board
   policy code naming the device, the pool/carveout, and the sunset
   gate, and every grant is logged at boot with the words
   "untranslated DMA (bypass-risk exception)". This keeps the
   existing no-exemption-list rule **[tree]** honest: the list, if
   Daniel approves one, is explicit, tiny, labelled, and expiring —
   not a trusted-device back door.
6. **Coherence.** DWC3 has no `dma-coherent` **[image]** → treated
   non-coherent on arm64 **[tree: `bus/src/dma.rs`]**, which is
   precisely why its DT carries the no-map pool; UFS and JPEG claim
   `dma-coherent` **[image]**. SysMMU consumers' coherence is
   unstated in DT **[image]**; per-device determination is part of
   each consumer slice, defaulting non-coherent (pool or
   cache maintenance), never assumed coherent.

### 5.3 What does not change

PCI/AMD-Vi/VT-d/SMMUv3 paths, `iommu=pt` polarity, strict unmap,
MSI direct-mapping, pool alias rules, and the rule that drivers
never receive raw physical addresses. SysMMU is a new `IommuHw`
backend + requester key + DT discovery behind the same seam, so
policy can tighten per device without driver rewrites — the
programme doc's M1 requirement **[source: programme §8]**.

### 5.4 Power, clocks, faults, secure side

- Units sit in consumer power domains (§1) with no DT clocks
  **[image]**; clock gating, if any, is inside the domain/CMU
  programme (#5677/#5679). Attach sequence: domain on → unit
  quiesced/blocked → table base programmed → invalidate → enable;
  detach is the reverse and must complete before domain off.
  Register access with domain off is a bug the driver must make
  impossible by construction (domain handle held while attached).
- Faults: two SPIs per v8 unit **[image]** (names **[unknown]**;
  vendor source decides which is fault vs secure). Policy: fault =
  device DMA stopped, domain left blocked, fault logged with unit
  `port-name` + consumer; never auto-retry into identity, never
  silently clear-and-continue. `sysmmu,secure-irq` /
  `sysmmu,secure_base` suggest a secure-world split **[unknown]**:
  NARF must establish which state ABL/TZ leaves each unit in
  before programming it (M1 state dump), and must not fight a
  secure owner for a unit — a unit it cannot fully own is `Deny`
  for its consumer.
- Suspend/resume and domain power cycling re-run attach from
  scratch; tables survive in RAM, unit state does not. D4 scope,
  designed-for now.

## 6. Exceptions and sunset table

| Exception | Devices | Granted for | Sunset gate (exception removed when…) | If gate never met |
|---|---|---|---|---|
| Restricted pool, untranslated | DWC3 gadget only, buffers only from `xhci_dma` 4 MiB pool **[image]**, gadget mode only, no host mode, no other master may allocate from the pool | D0/D1 debug loop (ACM/NCM) | A translation path for DWC3 is proven on silicon (none in DT — likely never), **or** D2 exit review re-approves it as permanent-with-eyes-open | Stays labelled bypass-risk in every boot log and release note; host-mode USB does not ship under it without a new Daniel call |
| Pinned carveout | Bootloader simplefb only, exact ABL-patched range, CPU writes only, no NARF-programmed scanout DMA | D0/D1 console + software desktop | DECON KMS with DPU SysMMU translation passes D2 display gate | Desktop stays software-rendered on carveout; no DECON plane programming without translation |
| (Conditional) Restricted pool | UFS, only if Daniel picks it in §8 call 2, pool sized/placed by that decision, writes gated separately from reads | D2 rootfs | A real UFS translation/secure path is proven, or rootfs moves to a translated device | No persistent rootfs writes; D2 does not claim persistence |

Sunset means code removal, not a comment: the grant, the pool
wiring, and the boot-log line go away in the slice that meets the
gate, and the PR that removes it cites this table.

## 7. Linux / vendor references **[source]**

- Mainline binding `Documentation/devicetree/bindings/iommu/
  samsung,sysmmu.yaml`: compatible `samsung,exynos-sysmmu`,
  `#iommu-cells = <0>`, many-to-one unit↔peripheral relation,
  ARMv7-format tables. This is the *older* SysMMU generation; it
  establishes the DT shape GS201 inherits, not the v8 register/PTE
  format.
  <https://www.kernel.org/doc/Documentation/devicetree/bindings/iommu/samsung%2Csysmmu.txt>
- Mainline `drivers/iommu/exynos-iommu.c`: driver for that older
  generation (32-bit IOVA/PTE, section+page tables). Useful for
  domain/attach shape; **not** evidence for sysmmu-v8 programming.
- RFC "[RFC 0/3] iommu/samsung: Introduce Exynos sysmmu-v8 driver"
  (Sam Protsenko, 2022-01-20): `samsung,sysmmu-v8` driver for
  Exynos850/GS101 taken from the GS101 downstream kernel
  (`drivers/iommu/samsung-iommu.c`, `samsung-iommu-fault.c`,
  `samsung-iommu-group.c` in that tree); minimal similarity to
  exynos-iommu; tested downstream, bind-only on mainline at RFC
  time. This downstream lineage is the register-format source for
  the driver slice, to be cited per fact there.
  <https://lore.kernel.org/linux-iommu/ec775e98-1164-1016-13c7-9247e751782a@samsung.com/T/>
- GS201 DT facts are **[image]** (§1–§3), not from any of the
  above; where vendor semantics are needed and not in hand, this
  design says **[unknown]** instead of extrapolating.

## 8. Daniel-call items (grouped, lean each)

1. **DWC3 gadget restricted-pool exception for D0/D1** (§6).
   Lean: **approve, time-boxed and labelled.** There is no unit to
   attach to **[image]**; without gadget DMA there is no D0/D1
   debug loop, and the pool is the stock confinement. Cost stated
   plainly: untranslated DMA from a USB gadget controller — hygiene,
   not isolation — until the sunset review.
2. **UFS policy for D2** (§4). Lean: **no rootfs writes until the
   secure-side path (fmp/smu/gsa **[image]**) is investigated**;
   D2 planning assumes read-only or sacrificial-partition rootfs
   under a separately approved restricted-pool exception if the
   investigation finds no AP-programmable translation. Reject
   silent identity UFS DMA.
3. **PCIe/Wi-Fi hard line** (§4): no BCM4389 association without
   pcie-sysmmu translation, even if that delays D2 Wi-Fi behind
   vendor-source archaeology. Lean: **hold the line.**
4. **DECON**: simplefb carveout D0–D1, KMS only with DPU SysMMU
   translation (§6). Lean: **approve**; no untranslated plane
   programming as a shortcut to D2 display.
5. **Seam work order** (§5.2, §9): requester-key + multi-unit
   backend + policy enum land as their own slice before the
   sysmmu-v8 driver, with fixture tests, so DWC3/UFS/PCIe lanes
   compose against one seam. Lean: **approve.**

## 9. Driver slices that follow (whole-slice PRs, main, no stacking)

1. **Seam slice**: `DmaPolicy` (default `Deny`), requester key,
   multi-unit backend registry, `platform_from_dt` multi-phandle
   `#iommu-cells = <0>` + group parsing, boot-log grant labelling.
   Fixture tests: DT blobs for group/consumer shapes in §2,
   fail-closed on unknown provider/cells, pool grant refused
   without sunset, identity refused under `Deny`/`Translated`
   without attach. No hardware programming.
2. **sysmmu-v8 backend**: register/PTE/TLB/fault programming from
   cited vendor source (§7), one group first (dpu), inherited-state
   audit, power-domain contract with #5679. Fixture/model tests
   first; silicon validation disclosed separately, DECON consumer.
3. **pcie-sysmmu backend** with #5689/#5690: channel pairing,
   `use-map-once` semantics from vendor source, Wi-Fi domain.
4. **DWC3 pool grant** with #5682 (only under call 1): pool-only
   allocation enforced in `DmaDevice`, gadget-only, sunset wired.
5. **UFS** with #5687 under call 2's outcome.

Exit criteria for #5680 itself: this design recorded (this PR),
Daniel's calls in §8 answered on the issue, and slice 1 filed/
dispatched. The issue does not close on the design alone if Daniel
wants the seam slice under the same number — his call, stated on
the issue.
