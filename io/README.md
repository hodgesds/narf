# io — DMA, IOMMU, P2P DMA

DMA buffer management and IOMMU/SMMU programming. Translated DMA
is the boot default (passthrough is the opt-in:
`iommu=pt` / `iommu=off` / `iommu.passthrough=1`); if no backend
can come up, DMA entry is fail-closed (`Blocked`: bus mastering,
configuration, allocation and mapping refuse) with the outcome
recorded in `per_domain_opt_in()` — never a boot panic and never
silently claimed translated. Default DMA domains are
per requester, shared by an IOMMU (ACS-alias) group.

- Spec: [`specification/spec.md`](./specification/spec.md)
- Research: [`research/README.md`](./research/README.md)
- Implemented: `DmaBuffer` + capability registry, coherent and
  staging allocation (unscoped allocation refuses in per-domain
  mode), `DmaDevice` from `narf_bus::dma::configure*`, per-domain
  translation backends for AMD-Vi, Intel VT-d and Arm SMMUv3
  (stage-2; stage-1 encodings fixture-only), strict unmap
  (invalidate + completion wait, quarantine on failure),
  interrupt remapping on x86_64, P2P topology oracle.
- Not implemented: P2P mapping (`p2p_map` refuses), ATS, a
  per-driver fault-handler registry / fault-rate escalation,
  per-driver DMA quota charging. Silicon validation of the
  IOMMU backends is not claimed; smokes cover register models
  and encodings.
