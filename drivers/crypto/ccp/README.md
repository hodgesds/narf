# drivers/crypto/ccp — AMD CCP Crypto Co-Processor Driver

`drivers/crypto/ccp` (`narf-drivers-crypto-ccp`) is the driver for the AMD CCP (Crypto Co-Processor), the
hardware crypto engine embedded in AMD SoCs alongside the Platform
Security Processor. The CCP and PSP share one PCI function (vendor
0x1022); the two drivers partition BAR2 between them — the PSP driver owns
the mailbox registers high in the BAR, while this driver touches only the
command-queue range at the base.

The CCP v5 engine is driven the way Linux's `ccp` driver drives it:

- **Queues.** Every exposed command queue that gets an LSB region of its
  own is brought up (`ccp5_init`). Requests take an idle queue
  round-robin; when none is idle they wait on a command list of up to
  100 (`MAX_CMD_QLEN`), and beyond that go to a backlog (`-EBUSY`) or
  are refused (`-ENOSPC`). Releasing a queue hands it to the oldest
  waiter and moves one backlogged request onto the command list.
- **Completion.** One descriptor is in flight per queue, each with
  interrupt-on-completion set. With MSI-X (or MSI on x86_64) the
  interrupt handler reads each queue's status and wakes the request
  (`ccp5_irq_handler` / `ccp5_irq_bh`); without one the request polls
  with a bound. A failed command moves the queue head to the tail, as
  `ccp5_do_cmd` does.
- **Key hygiene.** Every operation ends by zeroing the key and context
  LSB slots it used; the CPU zeroes the bounce and staging buffers when
  the queue is released, and an abandoned request leaves the queue
  marked for scrubbing before its next use.

Crypto API bindings (`ccp_crypto.rs`), all at offload priority 300
(Linux `CCP_CRA_PRIORITY`), each self-tested and fuzzed against the
generic implementation at registration:

| name | driver | notes |
|---|---|---|
| `ecb/cbc/ctr(aes)` | `ecb-aes-ccp` … | AES-128/192/256 |
| `xts(aes)` | `xts-aes-ccp` | one 16/512/1024/2048/4096-byte unit with AES-128/256 on the engine; anything else on the best CPU `xts(aes)` |
| `cmac(aes)` | `cmac-aes-ccp` | subkeys derived on the engine |
| `gcm(aes)` | `gcm-aes-ccp` | GHASH + GCTR; tags 4, 8, 12–16 bytes |
| `ecb/cbc(des3_ede)` | `ecb-des3-ccp`, `cbc-des3-ccp` | three-key TDEA |
| `sha1` … `sha512` | `sha1-ccp` … | |
| `hmac(sha1)` … `hmac(sha512)` | `hmac-sha1-ccp` … | two passes through the engine |
| `rsa` | `rsa-ccp` | raw RSA, 8–4096-bit moduli; registers once a generic `rsa` exists |
| `ecdh-nist-p256` | `ecdh-nist-p256-ccp` | ECC point multiply; peer and secret validated in software |

Linux binds no crypto API algorithm to the ECC engine; NARF binds ECDH
P-256 only. ECDSA, `rfc4106(gcm(aes))` (Linux's CCP does not bind it
either) and `rfc3686(ctr(aes))` (no generic to test it against) are not
bound.

The TRNG is an hwrng source named `ccp-<n>-rng` with the core's default
quality (`ccp_trng_read`: 32-bit words from `TRNG_OUT_REG`; more than
ten zero reads in a row is a device error). The passthrough engine is a
memcpy channel in the DMA engine (`ccp-dmaengine`).

Devices are matched by PCI id against Linux's `sp-pci.c` table: 0x1456,
0x1486 and 0x15DF as CCP v5a, 0x1468 as v5b. PSP-only functions do not
bind. Register and descriptor definitions are referenced against Linux's
`ccp-dev-v5.c`, `ccp-dev.h`, `ccp-ops.c`, `ccp-crypto-*.c` and
`sp-pci.c` (v7.3-rc4), cited under NARF's relicensing record.

`ccp_model.rs` is a register-level model of the engine (queues, LSB,
every engine above, the TRNG and the interrupt line) that the
`drivers/crypto` kernel tests run the driver against.

The crate was split out of `drivers/crypto`, which depends on it and
re-exports it, so the kernel's built-in binding is unchanged.

The crate is `no_std` with `alloc` and is built into the kernel; there
is no loadable-module build of it yet (`crypto/research/
linux-hw-crypto-gaps.tsv` row A20 says what is missing). Modules that
provide crypto algorithms or entropy sources register through the
`narf_crypto_*` and `narf_hwrng_*` kernel ABI exports
(`modules/src/kabi_crypto.rs`).
