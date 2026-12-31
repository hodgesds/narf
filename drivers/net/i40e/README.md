# drivers/net/i40e — Intel Ethernet 700-series NIC

Driver for the Intel X710 / XL710 / XXV710 / X722 40GbE family. Unlike
the register-poked Intel drivers, the 700 series is driven through
firmware: `i40e.rs` talks to the device over the Admin Transmit/Receive
Queues, with the supporting modules in `i40e/` — `hmc.rs` (Host Memory
Cache backing the LAN queues), `vsi.rs` (the switch element a queue
set belongs to), `ring.rs`, `rss.rs`, `offload.rs` (checksum/TSO),
`interrupts.rs`/`irq.rs` (MSI-X routing), and `runtime.rs` (interface
ownership and PF recovery). The file notes verification against a
Minisforum MS-03 carrying a dual-port X710.

Dual-build: the built-in build compiles the real driver. The `.ko`
build (`src/module_probe.rs`, `src/module_hw.rs`) is a single-queue-pair
datapath over the device KABI and the shared module platform: PF reset
(waiting out a global reset), its own admin queue, the LAN HMC in direct
mode, the main VSI with TC0 mapped to one queue pair, one MSI-X vector or
polling, queued TX with TX-queue and PF-rebuild recovery, link from
firmware link events, system sleep with Wake-on-LAN, and an exit-time
quiesce before the DMA mappings are released. It compiles `i40e/hmc.rs`,
`i40e/irq.rs`, `i40e/nvm.rs`, `i40e/vsi.rs` and `i40e/wol.rs` from the
built-in driver, so `i40e.ko` is licensed GPL-2.0-only.

- Spec: [drivers/net specification](../specification/spec.md)
