# spdm — SPDM Device Attestation Protocol

`spdm` is the SPDM (DMTF DSP0274) requester for NARF: the
protocol crate that will authenticate peripheral devices and
collect their firmware measurements over a transport the bus
drivers supply (PCIe DOE, MCTP — not yet implemented). The
implementation is clean-room from public DMTF references, with
no GPL Linux source consulted.

## What exists today (programme phase P1, #1864)

The session foundation, and nothing beyond it:

- **GET_VERSION** with real negotiation: the VERSION entry list
  is parsed (Table 10 nibble packing — SPDM 1.2 is `0x1200`),
  the highest common version wins, and responders offering
  only < 1.2 are refused by name.
- **GET_CAPABILITIES** in the 20-byte 1.2+ form, advertising
  honest requester flags (CERT_CAP | CHAL_CAP; the requester
  table has no MEAS_CAP) and requiring responder CERT_CAP +
  CHAL_CAP + MEAS_CAP=10b (signed measurements).
- **NEGOTIATE_ALGORITHMS** offering only what in-tree crypto
  can verify today — ECDSA P-256, RSA-PSS 2048/3072/4096,
  Ed25519, SHA-256 — with the ALGORITHMS selection parsed and
  anything unoffered rejected. P-384/SHA-384, a common device
  profile, is phase P5.
- **Transcript recording** of every request/response byte
  string in wire order (bounded), for the later M1/L1 hashes.
- **GET_DIGESTS** and **GET_CERTIFICATE** portion assembly:
  the chain blob is split into DER certificates and both hash
  bindings are checked (`SHA-256(blob)` vs the DIGESTS digest,
  `SHA-256(first DER)` vs the blob RootHash). The result is
  `UnverifiedCertChain` — the name is the point. No signature
  has been checked.

## What does not exist yet

- P2: certificate-chain signature verification (X.509 verifier
  relocated into `narf-crypto`), root-hash pinning, and
  trust-anchor provisioning (operator-provisioned, empty
  default = fail closed; no baked vendor roots initially).
- P3: CHALLENGE / CHALLENGE_AUTH transcript signature
  verification with a fresh kernel-RNG nonce.
- P4: signed GET_MEASUREMENTS and verified-only PCR
  extension. `VerifiedMeasurements` — the only type PCR
  extension accepts — has no constructor until then, so no
  SPDM byte can reach a PCR. `measure_device` in `frame`
  reports devices as unattested and surfaces failures as
  errors; it extends nothing.
- P5: P-384/SHA-384 profile.
- P6: DOE/MCTP transport and device registration. The
  attestation-device registry is empty on every boot today,
  and the whole programme is silicon-untested until hardware
  exists on the bench.

## Open question: PCR index

Older text here claimed measurements extend into PCR 17 or 18.
No in-tree caller passes a PCR for SPDM today, and
`measure_device` takes the index as a parameter it currently
does not use. Which PCR SPDM measurements belong in is a
maintainer decision for P4, not something this crate picks
silently.

The crate is `no_std` with `alloc`. It depends on
`narf-capabilities` for the SPDM cap kind, `narf-crypto` for
SHA-256, `narf-tpm` for the shared error type, and
`narf-scheduler` for async execution. The `kernel-test`
feature compiles the in-kernel smokes, which drive the session
against a spec-derived fake responder (including negative
cases: sub-1.2 responder, missing capabilities, unoffered
algorithm selection, digest/root-hash mismatch, truncated
certificate portion, ERROR mid-flow).

- Spec: [`specification/spec.md`](./specification/spec.md)
- Stage: P1 session foundation (attestation not yet proven)
