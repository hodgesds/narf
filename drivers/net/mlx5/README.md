# drivers/net/mlx5 — Mellanox ConnectX NIC

Clean-room driver for the Mellanox/NVIDIA ConnectX-4/5/6 family, from
the public Mellanox PRM. `mlx5.rs` holds PCI matching, the 4 KiB BAR0
init-segment decoder, and `bring_up`; the `mlx5/` modules implement
the staged build the spec tracks — `cmd.rs` and `mailbox.rs` (command
queue), `caps.rs` (HCA capabilities), `eq.rs`/`eqe.rs` (event queues),
`cq.rs`/`cqe.rs` (completion queues), `ring.rs` (SQ/RQ/CQ rings),
`qp.rs`/`wqe.rs` (queue pairs and work entries), `vport.rs`,
`mkey.rs`, `steering.rs` (flow steering: TIR/TIS/RQT), and
`bit_field.rs` (the PRM's MSB-first field layout). The crate
implements `HwNic`.

Dual-build: the built-in build compiles the PRM driver above. The
`.ko` build (`--no-default-features --features module`) is a separate
engine, `src/engine.rs` with its `mlx5_ifc.h` encoders in
`src/engine/ifc.rs`, that follows the Linux `mlx5_core`/`mlx5e` driver
(GPL-2.0; reimplemented in Rust, sources listed in the spec §10.8) over
the shared module platform: ConnectX-4/4 Lx/5/5 Ex/6/6 Dx physical
functions, firmware pages, one polled TX/RX channel, NIC RX steering
and carrier from the vport state. `src/module_probe.rs` registers the
PCI ids and publishes the interface; `src/module_tests.rs` checks it
against a host device model. The facade feature
`narf-drivers-net/mlx5-module-only` leaves the PCI ids to `mlx5.ko`.
Not covered yet: offloads, RSS, interrupts, VFs and unloading a bound
device.

- Spec: [`../specification/mlx5.md`](../specification/mlx5.md) ·
  [drivers/net specification](../specification/spec.md)
