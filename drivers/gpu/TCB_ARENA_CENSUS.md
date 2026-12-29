<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- SPDX-FileCopyrightText: NARF contributors -->

# GPU TCB-arena census (#5565)

Scope: every production static/registry in `drivers/gpu/` and the objects
behind the card/GEM/VM/submitter registries. Cross-domain structures
(allocated at probe or by one open, touched from DRM syscalls, IRQ/work
in other domains) move to the TCB arena (`TcbVec`/`TcbArc`/`TcbWeak`/
`TcbDeque`/`TcbString`, plus the tables in blocks of `narf_lib::tcb_map` for
handles, queues and lists that programs lengthen, and the local
`TcbMap`/`TcbSortedMap` tables in one piece of `src/tcb_map.rs`, which get
their room before the lock is taken: `make_room`, `lock_with_room`).

## Migrated

- Registry buffers: all production static `Vec`/`BTreeMap`/`String`
  registries (card registry, submitter/issued/deferred tables, GEM
  transfer/clearer/heap/LRU tables, VM table, CPU-mapping backing
  indexes, sysfs/debugfs/DP/I2C/HDCP node tables, Intel display/GT/
  legacy-owner/CCS/DMA/stolen/scanout tables, diagnostic seen-tables).
- Card: mode-state object (`TcbArc<IrqSafeSpinLock<Card>>`), node
  metadata + ACL, DRM files, event waits/queue, and `Card` internals
  (connectors/modes, encoders, CRTCs, framebuffers + `comm`, dumb
  backings/handles, virtgpu imports, property blobs, committed modes,
  placements, masters/magics, native outputs EDID/timings, VRR, CRTC
  color gamma store, native planes, tiling, content protection,
  connector core EDID, Intel deferred owners/blob pins) and the DRM
  core GEM table.
- GEM: AMD and Intel `GemObject`/`GemPlacement`/`ScanoutPin`/
  `GemMapping`/`GemTable`/`CardStats`/`PendingBudget` payloads, handle
  tables, backing frame/user-pin/foreign lists, retired placements,
  metadata, CPU-mapping backings and frame-owner indexes.
- VM: AMD `VmInner`/`MappedObject`/entity receipts, sorted mapping
  records, kernel-fence holds, context table + `Health`, CS queue/
  history, VMID pool/manager; Intel Xe VM/queue, i915 render VM +
  namespace/context tables, USM ASID table + fault queues, SVM
  VMA/range lists, GGTT ledger, VRAM resident list.
- Submitters: concrete Navi22/GFX11/Navi48 submitter objects are
  arena-allocated and registered through an arena wrapper; the queue
  lane tokens, entity queues and job history are arena-backed.
- Sync/prime/scheduler: `SyncObjCore`, syncobj handle table, eventfd
  point table, PRIME bindings, scheduler contexts/job queues/deps.
- Intel payloads: `UserContext`, `CompletionFence`, `Vram`, `Usm`,
  KMS `Display`, GT/legacy `Owner`, CCS `ClientGate`, runtime-power
  `Control`, KMS queue.

## Leftovers, with reasons

- Dyn trait objects: `TcbArc` is sized-only, so outer heap wrappers
  remain for `Arc<dyn DrmCard>`, `Arc<dyn Submitter>` (concrete
  submitter inside is arena-backed), `Arc<dyn VramTransfer/VramClear>`,
  `Arc<dyn DrmFence/DmaFence>` (incl. `JobFence`/`Completion`/`Moved`),
  `Arc<dyn MmapLifetime/DmaBufVmap>`, `TcbArc<dyn FileOps>`,
  `Arc<dyn RemoteMm/MmuIntervalNotifierOps>`, backend dyn objects,
  `Box<dyn Any + Send + Sync>` deferred holds, `Weak<dyn Send + Sync>`
  wipes, and the outer `Box<dyn Send + Sync>` foreign-lease wrapper
  (placement inside is arena-backed). Closing these needs unsized
  `TcbArc` support in lib.
- External-crate payloads GPU cannot reallocate: I2C adapters,
  Kobjects, dma-buf objects, address spaces, VRAM reservations,
  runtime-PM devices, DMA buffers, color programs/LUTs handed to
  hardware paths.
- DMA/device-visible: DMA buffers, page-table nodes/tables, scanout
  and ring allocations, firmware/device-owned structures stay in
  DMA/device ownership by design.
- Per-device private: singleton device owners/controllers/snapshots
  that never cross domains (cold-boot quarantine owners, USB-C sinks,
  HDCP slots, stolen-memory claims, gen12 cold owners, MTL scanout
  allocations) keep their private allocation; only their registry
  buffers moved.
- `intel_dpcd_bl_owner::Device` uses `Arc::new_cyclic`; `TcbArc` has
  no cyclic constructor.
- Test-only fixtures (seen/quarantine tables, fixture submitters)
  stay heap except where production types forced updates.
- Transient buffers (ioctl replies, submission staging, atomic
  transaction state, result vectors) stay caller-heap; they do not
  outlive the call.

## Performance notes

`TcbMap` is linear and used for cold control tables; `TcbSortedMap`
(binary search) backs frame-owner, context/namespace, Xe VM/queue,
and eventfd point tables. GEM handles, buffer lists, contexts, USM ASIDs
and the CS queue's entities are in trees (`narf_lib::tcb_map::TcbMap`).
Remaining linear scans: AMD VM per-object mapping scan (relocation already
walks registered VMs), job-history entity scan.
