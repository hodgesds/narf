# drivers/dma — DMA engine core

`drivers/dma` is NARF's shared DMA engine layer, the counterpart of Linux's
`drivers/dma/dmaengine.c`, `virt-dma.c` and `of-dma.c`. Controller drivers
register as providers: they describe their channels and capabilities
(memcpy, memset, slave scatter-gather, cyclic), turn a transfer into
hardware descriptors and start them. The core owns everything else: per
channel submitted, issued and active queues, cookie assignment and
completion, completion callbacks and futures, terminate, pause and resume,
and residue reporting. Peripheral drivers ask for a channel by capability,
by controller name, or by devicetree `dmas` / `dma-names`, so they no
longer need to know which controller sits beside them.

`dmatest` is Linux's memory-to-memory self-test and runs against any memcpy
channel. The kernel smokes (subsystem `drivers/dma`) drive the core through
a modelled controller. The crate allocates no DMA memory (callers pass bus
addresses from `narf_io` buffers), refuses a segment longer than the
controller's limit instead of splitting it, and has no `async_tx` chaining.

Loadable modules register memcpy providers through the
`narf_dmaengine_register_memcpy` kernel ABI export
(`modules/src/kabi_dmaengine.rs`): the kernel wraps the module's
synchronous copy callback in a `Provider`, as the loadable AMD CCP does for
its passthrough engine.
