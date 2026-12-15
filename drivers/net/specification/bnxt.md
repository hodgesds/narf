# bnxt (Broadcom NetXtreme-C/E) driver specification

Ethernet driver for Broadcom NetXtreme-C/E (BCM574xx family;
the registered refusal id is BCM57414 `14e4:16d7`), built from
Linux `drivers/net/ethernet/broadcom/bnxt/` and the HWRM
hardware/software interface in `include/linux/bnxt/hsi.h`. No
NetXtreme-C/E is in the recorded fleet; everything here is
fixture-validated only and no silicon claim is made. Issue
#3949 tracks the programme; this document is slice 1 (grounded
HWRM admission formats).

## Device model

The function is firmware-managed: a resource manager (HWRM,
running on the adapter's management processors — Chimp/Kong
channels) owns rings, VNICs, filters and PHY. The host driver
allocates every datapath object by HWRM request and only then
touches descriptor rings. Bring-up is therefore a negotiation
sequence — VER_GET → FUNC_RESET → FUNC_QCAPS → driver/buffer
registration → VNIC/ring/filter allocation — and any firmware
refusal must refuse probe, never present as bound.

## HWRM framing (Linux `hsi.h`, `bnxt_hwrm.c`)

All HWRM structures are little-endian. A request starts with
`struct input` (16 bytes): `req_type`, `cmpl_ring`, `seq_id`,
`target_id` (`__le16` each), `resp_addr` (`__le64`, DMA address
firmware writes the response to). Linux
`bnxt_hwrm_cmd_hdr_init` fills these; polled mailbox commands
use `cmpl_ring = 0xffff` and `target_id = 0xffff`
(`BNXT_HWRM_TARGET`, the function itself; Kong/APE/tools
targets are `0xfff9`/`0xfffa`/`0xfffd`). `seq_id` is assigned
by the transport at send time and echoed in the response;
out-of-sequence responses are discarded by Linux.

A response starts with `struct output` (8 bytes): `error_code`,
`req_type`, `seq_id`, `resp_len`. Completion is signalled by
the trailing `valid` byte of the response structure becoming
`HWRM_RESP_VALID_KEY` (1); Linux polls that byte, issues
`dma_rmb`, then reads the rest. Request/response size bounds:
`HWRM_MAX_REQ_LEN` 128 (older devices support only 128-byte
requests), `HWRM_MAX_RESP_LEN` 704.

Error codes (`ret_codes`): SUCCESS 0, FAIL 1, INVALID_PARAMS 2,
RESOURCE_ACCESS_DENIED 3, RESOURCE_ALLOC_ERROR 4,
INVALID_FLAGS 5, INVALID_ENABLES 6, UNSUPPORTED_TLV 7,
NO_BUFFER 8, UNSUPPORTED_OPTION 9, HOT_RESET_PROGRESS 0xa,
HOT_RESET_FAIL 0xb, HWRM_ERROR 0xf, BUSY 0x10,
RESOURCE_LOCKED 0x11, PF_UNAVAILABLE 0x12,
ENTITY_NOT_PRESENT 0x13, UNKNOWN_ERR 0xfffe,
CMD_NOT_SUPPORTED 0xffff. The `0x8000` TLV-encapsulated marker
is not a plain error and is not decoded as one.

`wire::encode_input`, `wire::decode_output` (identity + error
validation) and `wire::resp_is_valid` transcribe this framing.

## Admission sequence (slice 1 formats)

Request types (`cmd_nums`): VER_GET 0x00, FUNC_RESET 0x11,
FUNC_QCAPS 0x15, FUNC_CFG 0x17, FUNC_DRV_UNRGTR 0x1a,
FUNC_DRV_RGTR 0x1d, FUNC_BUF_RGTR 0x1f, VNIC_ALLOC 0x40,
VNIC_FREE 0x41, VNIC_CFG 0x42, RING_ALLOC 0x50, RING_FREE 0x51.

1. **HWRM_VER_GET** (input 24 B, output 176 B): the request
   advertises the HWRM interface version the driver speaks
   (`HWRM_VERSION` 1.10.3 at transcription); the response
   reports negotiated interface/firmware versions,
   `dev_caps_cfg` (SHORT_CMD_SUPPORTED 0x4,
   SHORT_CMD_REQUIRED 0x8, KONG_MB_CHNL_SUPPORTED 0x10, …),
   chip number, `max_req_win_len`, `max_resp_len`,
   `def_req_timeout`, and flags — `DEV_NOT_RDY` (0x1) means
   retry/refuse, never proceed. `wire::encode_ver_get` /
   `wire::parse_ver_get`.
2. **HWRM_FUNC_RESET** (input 24 B): `enables`, `vf_id`,
   `func_reset_level` (RESETALL 0, RESETME 1, RESETCHILDREN 2,
   RESETVF 3). A PF resetting itself uses RESETME with no VF
   id. `wire::encode_func_reset`. Note Linux exempts VER_GET
   and FUNC_RESET from its no-firmware-access gate — they are
   the recovery path, which is why they are slice 1.
3. **HWRM_FUNC_QCAPS**: response prefix carries `fid`,
   `port_id`, capability flags, permanent MAC, and ring/VNIC
   maxima. Admission for a polled single-queue-pair datapath
   requires ≥1 TX ring, RX ring, completion ring and VNIC
   (`wire::FuncQcaps::admits_datapath`); presence does not
   prove allocation will succeed.

## Not yet transcribed (later slices)

Mailbox transport (doorbell/BAR layout, Chimp vs Kong channel
selection, short-command format `hwrm_short_input` signature
`0x4321`), async-event buffer registration, VNIC/filter
allocation, TX/RX/completion descriptor formats, doorbells,
PHY/link configuration. None of these constants are guessed in
slice 1. The transport slice goes over the shared
`drivers/net/module_platform.rs` BAR/DMA/netif KABI so both
builds share one engine (mlx4 shape).

## Admission and honesty rules

- Probe still refuses (`NotForThisDriver` built-in, `-ENOSYS`
  module) until the transport slice can complete
  VER_GET → FUNC_RESET → FUNC_QCAPS and allocate a datapath;
  firmware negotiation failure refuses probe.
- Admission does not widen beyond the existing BCM57414 match
  in slice 1; the full Linux `bnxt_pci_tbl` arrives with the
  datapath that can bind those parts.
- No allocation at registration/refusal time; response DMA
  allocates only on a real bind attempt and is retained on
  failure until a reset/drain proof exists (mlx4 rule).
- No `"m"` config row until a real datapath binds in both
  builds (#3944 lane-2 rule).

## Open questions / calls owed

1. Hardware: no NetXtreme-C/E in the fleet — acquire a card
   (BCM57414 is the registered id; newer BCM575xx parts speak
   newer HWRM) or stay fixture-only.
2. Channel: Chimp mailbox first (older parts) vs Kong
   (required by some newer parts, `KONG_MB_CHNL_SUPPORTED`).
3. Short-command requirement: parts advertising
   `SHORT_CMD_REQUIRED` cannot use the long request format for
   VER_GET; admission must branch on `dev_caps_cfg` — but the
   caps are only known after a first VER_GET, so the transport
   slice needs Linux's exact fallback order.
