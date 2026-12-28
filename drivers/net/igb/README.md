# drivers/net/igb — Intel I210/I211/82576/I350 Gigabit NIC

Driver for the Intel I210 / I211 / 82576 / I350 1 GbE family. `igb.rs`
shares the Foxville/82575+ advanced-descriptor datapath that `igc`
implements (advanced one-buffer RX, advanced TX data/context
descriptors, per-queue `SRRCTL`, the `0x1500` extended MSI-X block);
its functional delta vs igc is the per-queue `TXDCTL`/`RXDCTL` ENABLE
handshake, gating each queue's DMA engine until the chip reflects the
enable. `igb/vmdq.rs` holds the SR-IOV/VMDq pool support, and the
crate implements `HwNic`.

Dual-build: the built-in build compiles the real driver; the `.ko`
build (`src/module_probe.rs`) is a single-queue datapath over the device
KABI and the shared module platform — reset, MAC, queue-0 advanced RX/TX
rings, one MSI-X vector or polling, queued TX with ring recovery, system
sleep with Wake-on-LAN, and an exit-time DMA quiesce. Both builds compile
`src/sleep.rs` (suspend program, wake filters) and `src/igb/nvm.rs` (which
ports may wake). See §6 of the specification.

- Spec: [`../specification/igb.md`](../specification/igb.md) ·
  [drivers/net specification](../specification/spec.md)
