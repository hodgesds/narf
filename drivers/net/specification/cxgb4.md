# cxgb4 (Chelsio T4/T5/T6) driver specification

Ethernet driver for Chelsio Terminator T4/T5/T6 adapters
(vendor `1425`, vendor-wide refusal match today), built from
Linux `drivers/net/ethernet/chelsio/cxgb4/`, principally the
firmware command interface in `t4fw_api.h`. No Chelsio adapter
is in the recorded fleet; everything here is fixture-validated
only and no silicon claim is made. Issue #3950 tracks the
programme; this document is slice 1 (grounded FW-mailbox
admission formats). cxgb4 is the largest of the three
server-NIC programmes (enic #3948, bnxt #3949).

## Device model

Firmware (running on the adapter's uP) owns ports, queues and
the SGE (Scatter-Gather Engine) datapath. The host negotiates
through a **mailbox** of firmware commands, allocates a virtual
interface (VI) and ingress/egress queues, and then exchanges
CPL messages over SGE rings. One function is MASTER (resets and
initializes firmware); other functions are SLAVEs that must not
reset. Getting MASTER/SLAVE wrong corrupts other functions, so
admission starts with HELLO and its `INIT` report.

## FW command framing (Linux `t4fw_api.h`)

Firmware commands are **big-endian** (`__be32` fields) — the
opposite of bnxt HWRM. Every command starts with two header
words:

- `op_to_write`: opcode bits 24..32, `FW_CMD_REQUEST` bit 23,
  `FW_CMD_READ` bit 22, `FW_CMD_WRITE` bit 21, `FW_CMD_EXEC`
  bit 20. Linux `INIT_CMD(var, cmd, rd_wr)` sets
  opcode | REQUEST | access.
- `retval_len16`: return value bits 8..16
  (`FW_CMD_RETVAL_G`), length in 16-byte units bits 0..8
  (`FW_LEN16`).

Return values (`enum fw_retval`) mirror errno: SUCCESS 0,
EPERM 1, ENOENT 2, EIO 5, EAGAIN 11, ENOMEM 12, EFAULT 14,
EBUSY 16, EEXIST 17, ENODEV 19, EINVAL 22, ENOSPC 28,
ENOSYS 38, ENODATA 61, EPROTO 71, ENETDOWN 100, ENOBUFS 105,
ETIMEDOUT 110, EINPROGRESS 115.

Opcodes used by admission/bring-up (`enum fw_cmd_opcodes`):
RESET 0x03, HELLO 0x04, BYE 0x05, INITIALIZE 0x06,
CAPS_CONFIG 0x07, PARAMS 0x08, PFVF 0x09, IQ 0x10,
EQ_ETH 0x12, VI 0x14, VI_MAC 0x15, VI_RXMODE 0x16,
VI_ENABLE 0x17, PORT 0x1b, ERROR 0x80.

Capability bits (`enum fw_cmd_cap`) negotiated via
CAPS_CONFIG: PF 0x01, DMAQ 0x02, PORT 0x04, PORTPROMISC 0x08,
PORTSTATS 0x10, VF 0x80. A datapath needs PF + DMAQ + PORT
granted (`wire::caps_admit_datapath`).

`wire::encode_cmd_header` / `wire::decode_cmd_header`
transcribe the framing.

## Admission sequence (slice 1 formats)

1. **FW_HELLO_CMD** (16 B: header, `err_to_clearinit`, `fwrev`).
   Linux `t4_fw_hello` sends REQUEST|WRITE with
   `err_to_clearinit` carrying the MASTER stance
   (`MASTERDIS` bit 29 if the function cannot be MASTER,
   `MASTERFORCE` bit 28 if it must), the mailbox-master field
   (bits 24..28; own mailbox when forcing, else all-ones), the
   async-notification mailbox (shift 20), stage OS (shift 17,
   value 0) and `CLEARINIT` (bit 16). HELLO is retried up to
   `FW_CMD_HELLO_RETRIES` (3) because it can race a MASTER
   reset. The response reports `ERR` (bit 31), `INIT` (bit 30 —
   firmware already initialized by a MASTER, so this function
   must not RESET/INITIALIZE), the mailbox master id, and the
   firmware revision. `wire::encode_hello` /
   `wire::parse_hello` (a request echo or non-SUCCESS retval
   refuses).
2. **FW_CAPS_CONFIG_CMD** negotiates the capability mask above;
   only the mask semantics are slice 1 — the command body
   (memory type/address config fields) is transcribed with the
   transport slice.
3. RESET / INITIALIZE (MASTER only), PARAMS, PFVF, then
   VI/IQ/EQ allocation and PORT configuration follow in later
   slices.

## Not yet transcribed (later slices)

Mailbox register layout and polling, firmware image
loading/upgrade, SGE egress/ingress queue formats and
doorbells, CPL RX/TX messages, VI/MAC/RXMODE programming,
port/link configuration, the full `t4_pci_id_tbl.h` device
table (function-number-encoded ids). None of these constants
are guessed in slice 1. The transport slice goes over the
shared `drivers/net/module_platform.rs` BAR/DMA/netif KABI so
both builds share one engine (mlx4 shape).

## Admission and honesty rules

- Probe still refuses (`NotForThisDriver` built-in, `-ENOSYS`
  module) until the transport slice can complete
  HELLO → CAPS_CONFIG and allocate a VI/queues; firmware
  negotiation failure refuses probe.
- The vendor-wide refusal match stays: slice 1 does not widen
  or narrow admission. A datapath slice must replace it with
  the grounded per-device table before binding anything, so
  non-Ethernet Chelsio functions are never claimed.
- MASTER discipline: a function that HELLO reports as
  already-initialized never issues RESET/INITIALIZE.
- No allocation at registration/refusal time; mailbox DMA
  allocates only on a real bind attempt and is retained on
  failure until a reset/drain proof exists (mlx4 rule).
- No `"m"` config row until a real datapath binds in both
  builds (#3944 lane-2 rule).

## Open questions / calls owed

1. Hardware: no Chelsio T4/T5/T6 in the fleet — acquire a card
   (generation matters: T4 firmware interface vs T5/T6
   extensions) or stay fixture-only.
2. Firmware image: cxgb4 normally loads `cxgb4/t4fw.bin` etc.
   from the host. NARF does not commit firmware; the import
   path (`cargo xtask import-firmware`) and MASTER-only upgrade
   policy need a call before the transport slice.
3. MASTER policy: which function may force MASTER in a
   multi-function adapter, and what happens when another OS
   function already is MASTER.
