# drivers/net/vmxnet3 — VMware vmxnet3 paravirtual NIC

Paravirtual driver for guests on VMware ESX/Workstation. `vmxnet3.rs`
implements the documented bring-up sequence (Stages 0–2): map the two
4 KiB BARs — BAR0 for doorbells, BAR1 for the control plane — negotiate
the revision and UPT version, allocate the `Vmxnet3_DriverShared`
structure in DMA-coherent memory, and wire TX/RX rings (Stage 2 wires
ring 1 only). Stage 3 adds the datapath: single-descriptor TX with the
staged-gen publish protocol, completion-driven RX drain and refill,
polling TX/RX pumps (no MSI-X vector bound yet), carrier publication
via `GET_LINK` + ECR events, and a `HwNic` implementation registered
with the net stack. `vmxnet3/regs.rs` holds register offsets and
command codes; `vmxnet3/shared.rs` holds the shared structure and
descriptor types.

QEMU fixture: `XTASK_QEMU_VMXNET3=1 cargo narf run run` swaps the legacy
NIC model for QEMU's emulated vmxnet3 (0x07B0) on the same `n1`
backend, so the datapath + publication smoke runs under QEMU; the
smoke skips when no vmxnet3 device is present.

Dual-build: the built-in build compiles the real driver; the `.ko`
build (`--no-default-features --features module`) carries its own
datapath in `src/module_probe.rs` over the device KABI
(`drivers/net/module_platform.rs`), reusing `regs.rs` and `shared.rs`.
It brings up one TX/RX queue pair (RX ring 1 only, copy mode, MTU
1500, no offloads), uses one MSI-X vector with a 100-ms watchdog or
falls back to the budgeted poller, publishes through
`network::publish`, and resets the device on TQERR/RQERR events. The
facade feature `narf-drivers-net/vmxnet3-module-only` keeps the
built-in driver from claiming the device so an early-loaded
`vmxnet3.ko` owns it. Host tests:
`cargo test -p narf-drivers-net-vmxnet3 --no-default-features --features module`.

- Spec: [drivers/net specification](../specification/spec.md)
