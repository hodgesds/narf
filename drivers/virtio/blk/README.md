# drivers/virtio/blk — virtio-blk over PCI (dual-build)

`narf-drivers-virtio-blk` is the loadable-module build of virtio-blk
(`virtio_blk.ko`) and the shared definitions both virtio-blk drivers use.

- **`defs`** (both builds): the virtio-PCI capability and common
  configuration layout, device-status and feature bits, split-virtqueue
  descriptor flags, and the virtio-blk request types, status bytes and
  configuration offsets (VirtIO 1.2). The built-in driver in
  `narf-drivers-virtio` (`blk_pci`, `blk`, `pci`, `queue`, crate root)
  re-exports them, so built-in and module program identical values.
- **`codec`** (both builds, host tested): capability discovery and the
  mapping checks of Linux `vp_modern_map_capability`, feature negotiation,
  the `config_generation` re-read rule, disk geometry (`blk_size`,
  `size_max`, read-only, volatile cache), the ring-page layout and request
  encoding.
- **built-in build** (default): the definitions and codec only. virtio-blk
  PCI functions bind to the full built-in driver in `narf-drivers-virtio`
  (MSI-X completion, many requests in flight, multi-segment chains).
- **module build**: a working driver for modern (0x1AF4:0x1042) and
  transitional (0x1AF4:0x1001) virtio-blk PCI functions that negotiate
  `VIRTIO_F_VERSION_1`, built only on KSYMTAB exports:

  1. probe finds the common, notify and device-configuration structures,
     maps their BARs as control registers, resets the device and
     negotiates features (`VERSION_1`, `ACCESS_PLATFORM`, `SIZE_MAX`,
     `RO`, `BLK_SIZE`, `FLUSH`);
  2. it programs queue 0 with one split virtqueue in a module-owned DMA
     page (descriptor table, both rings, request header, status byte) and a
     64 KiB DMA data buffer, asks for no interrupts, reads the block
     configuration under `config_generation`, sets DRIVER_OK;
  3. it registers `/dev/vd<letter>` with `narf_blk_register`; each
     request fills a fixed header → data → status chain (header → status
     for a flush), kicks the queue, polls the used index with
     `narf_dma_wait8` and copies data with `narf_blk_copy_in`/`_out`.

  Module exit resets every live device before its DMA is released (the
  e1000/igc `narf_dma_retain_on_teardown` protocol). It links nothing but
  KSYMTAB imports: no allocator, no slice copies, no indexing that could
  panic (cargo narf's `nm -u` gate).

```
cargo narf build build-module --package narf-drivers-virtio-blk \
  --no-default-features --features module
```

To hand virtio-blk to the module, build the kernel with
`narf-drivers-virtio`'s `virtio-blk-module-only` feature, which withdraws the
built-in `virtio-blk-pci` registration.

Limits: one request at a time per disk, polled; queue 0 only; requests of at
most 64 KiB (less when the data buffer is not physically contiguous or the
device's `size_max` is smaller); no discard, write-zeroes or zoned commands;
legacy-only (pre-1.0) devices are refused.

A loadable module cannot read the PCI Capabilities Pointer (offset 0x34 is
below the window `narf_pci_config_read32` allows), so `codec::find_caps`
scans the capability area for virtio-shaped headers and keeps one only when
its own link chain is well formed; two unrelated candidates of one type are
refused rather than guessed. There is no QEMU smoke for the module yet.
