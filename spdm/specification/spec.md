# narf-spdm — Specification

> Status: **P1** (session foundation, #1864). Clean-room SPDM
> requester. Attestation is not yet proven: no certificate
> signature, challenge response, or measurement signature is
> verified, and no SPDM byte reaches a PCR.

## 1. Purpose & scope

**Owns:** SPDM (Security Protocol and Data Model) session
management and, eventually, device attestation and measurement
collection.

**Does NOT own:** Hardware-specific transport (PCIe DOE,
MCTP), which is handled by the bus drivers (programme P6).

## 2. Assumptions

- Transport layers (e.g., PCIe DOE) provide reliable delivery
  of whole SPDM messages.
- Measurement extension targets the system TPM, through the
  typed gate in §5 only.

## 3. Public interface

```rust
#[async_trait]
pub trait AttestationDevice: Send + Sync {
    /// One raw SPDM send/receive.
    async fn send_receive(&self, request: &[u8])
        -> Result<Vec<u8>, SpdmError>;
}

impl SpdmSession<'_> {
    /// VCA: GET_VERSION + GET_CAPABILITIES +
    /// NEGOTIATE_ALGORITHMS. Fails closed at each step.
    pub async fn establish(&mut self) -> Result<SpdmCaps, SpdmError>;
    /// GET_DIGESTS: slot mask + per-slot chain digests.
    pub async fn get_digests(&mut self) -> Result<SlotDigests, SpdmError>;
    /// GET_CERTIFICATE portion loop + chain split + hash
    /// bindings. Explicitly unverified.
    pub async fn get_certificate_chain(&mut self, slot: u8)
        -> Result<UnverifiedCertChain, SpdmError>;
    /// Recorded request/response bytes, wire order.
    pub fn transcript(&self) -> &[u8];
}
```

## 4. SPDM flow and programme phases

Implemented (P1): GET_VERSION (negotiate highest common,
support 1.2/1.3, refuse < 1.2), GET_CAPABILITIES (honest
requester flags CERT_CAP|CHAL_CAP; require responder CERT_CAP
+ CHAL_CAP + MEAS_CAP=10b), NEGOTIATE_ALGORITHMS (offer only
ECDSA P-256, RSA-PSS 2048/3072/4096, Ed25519, SHA-256; reject
unoffered selections), transcript recording, GET_DIGESTS,
GET_CERTIFICATE with `SHA-256(blob) == DIGESTS digest` and
`SHA-256(first DER) == RootHash` checked. P1 accepts only
chains that include the root certificate first (fail closed).

Planned: P2 chain signature verification + trust-anchor
provisioning (empty default = fail closed), P3 CHALLENGE /
CHALLENGE_AUTH, P4 signed GET_MEASUREMENTS + verified-only
PCR extension, P5 P-384/SHA-384, P6 DOE/MCTP transport +
device registration (silicon-untested until then).

## 5. Measurement extension to TPM

PCR extension accepts only `VerifiedMeasurements`, which has
no constructor until P4. `frame::measure::measure_device`
runs the P1 foundation, reports the device unattested, and
surfaces attestation failures as errors; it extends nothing.
The PCR index for SPDM measurements is an open maintainer
question (historical text said 17/18; no caller passes one
today).

## 6. Dependencies

- `narf-capabilities`: for `Spdm` CapKind.
- `narf-crypto`: SHA-256 for chain hash bindings.
- `narf-tpm`: shared error type.
- `narf-scheduler`: async execution.

## 7. Sources (public only)

All code in this crate is derived strictly from the
references below. **No GPL Linux source consulted.**

- **DMTF DSP0274 "Security Protocol and Data Model (SPDM)
  Specification"** — section/table numbers cited in code are
  the 1.2.0 numbering. §8.3 message header, §8.4/§8.5 request
  and response codes (Tables 4/5: GET_MEASUREMENTS `0xE0`,
  MEASUREMENTS `0x60`), §10.2 GET_VERSION / VERSION (Tables
  8–10; VersionNumberEntry nibble packing, 1.2 = `0x1200`),
  §10.3 GET_CAPABILITIES / CAPABILITIES (Tables 11–14;
  requester flags have no MEAS_CAP, responder MEAS_CAP is
  bits [4:3]), §10.4 NEGOTIATE_ALGORITHMS / ALGORITHMS
  (Tables 15/21), §10.6.1 certificate chains (Table 28 blob
  format), §10.7 GET_DIGESTS / DIGESTS (Tables 29/30),
  §10.8 GET_CERTIFICATE / CERTIFICATE (Tables 31/32),
  §10.9 CHALLENGE / CHALLENGE_AUTH, §10.11 GET_MEASUREMENTS,
  §10.12 ERROR (Tables 47/48). SPDM 1.3 adds optional fields
  this requester does not request; core field offsets parsed
  here are stable across 1.2/1.3.

## 8. Handshake submodule (`handshake`)

`handshake` is the clean-room codec layer: per-message
builders, response parsers, capability/algorithm constants,
and the certificate-chain splitter. `messages` holds the
header, code enums, and the simple request encoders. The
session driver in `lib.rs` composes them and owns state
(negotiated version/caps/algorithms, digests, transcript).
