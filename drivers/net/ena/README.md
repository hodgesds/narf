# drivers/net/ena — Amazon Elastic Network Adapter

The network card of EC2 instances: PCI `1d0f:0051`, `0ec2`, `1ec2`, `ec20`
and `ec21`. Derived from Linux v6.8 `drivers/net/ethernet/amazon/ena/`
(GPL-2.0-only).

- `src/hw.rs` — registers, admin commands, descriptors and completions as the
  device reads and writes them.
- `src/com.rs` — the device's reset, its admin queue and its event queue
  (Linux `ena_com.c`).
- `src/packet.rs`, `src/ring.rs` — a frame's offloads, and the queue pairs
  that move frames (Linux `ena_eth_com.c`, `ena_netdev.c`).
- `src/adapter.rs` — one device: feature negotiation, queues, resets and the
  one-second watch over keep-alives, missing completions and empty rings.
- `src/pci.rs` — BARs, MSI-X and power.
- `src/netdev.rs`, `src/ethtool.rs`, `src/xdp.rs` — the network interface.
- `src/tests.rs`, `src/tests/model.rs` — the tests, against a device in
  software.

It uses a queue pair and an MSI-X vector per CPU (up to the device's limit),
low-latency queues where the device has them (the descriptors and headers are
written to its memory), TCP segmentation, checksum offload both ways,
receive hashing, adaptive receive interrupt moderation, and native XDP with
transmit queues of its own. `ethtool` reaches statistics, ring and channel
counts, coalescing, the receive hash and its table, and the push mode.

Differences from Linux:

- `ethtool -L` keeps the hash key and fields, and spreads the table again
  unless the user has set it. Linux resets all of it.
- `XDP_TX` copies the frame into a transmit buffer.
- The interface is up from the start; NARF's stack takes it down on request.
- After a reset that failed, the driver tries again about every ten seconds.
  Linux leaves the device down.
- `ethtool -N rx-flow-hash` with fields that the device cannot hash fails. Linux
  logs that and reports success.
- TCP segmentation needs a device that does it for IPv4 and IPv6: NARF has one
  feature bit for both.
- Small frames are not copied out of their receive buffers: there is no
  `ETHTOOL_RX_COPYBREAK`, and `rx_copybreak_pkt` stays 0.
- PTP and the customer metrics of later Linux versions are not covered, and
  there is no `.ko`. `[drivers.net] ena = "y" | "n"`.

QEMU has no such device. The tests run the driver against `model.rs`:

```
cargo narf test test --kernel-tests-only --subsystem drivers/net/ena
```

- Spec: [`../specification/spec.md`](../specification/spec.md)
