# MLDSA87-Ed301-SHAKE256 — private experimental profile

This experimental profile adapts [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)
by replacing Ed448 with [Ed301-EdDSA-v2](Ed301-EdDSA-v2.md). It is not
registered by that RFC and is not intended for production.

## Fixed choices

| Item | Value |
| --- | --- |
| OpenSSL key and signature name | `MLDSA87-Ed301-SHAKE256` |
| Provider module | `ed301_mldsa87` |
| Project OID, key and signature | `1.3.6.1.4.1.66282.301.7` |
| Private-use TLS 1.3 SignatureScheme | `mldsa87_ed301_shake256` (`0xFE86`) |
| Prefix | ASCII `CompositeAlgorithmSignatures2025` (32 bytes) |
| Label | ASCII `COMPSIG-MLDSA87-Ed301-SHAKE256` (30 bytes) |
| Pre-hash | SHAKE256 with exactly 64 **bytes** of output |
| Post-quantum component | Pure ML-DSA-87, [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) |
| Traditional component | Ed301-EdDSA-v2, empty native context |

No string includes a terminating NUL. The label is fixed; a caller cannot
select a different pairing, digest or label. The private OID, label, Ed301
widths and TLS assignment are specific to this profile. In particular,
`1.3.6.1.5.5.7.6.51` and the Ed448 label in RFC 10073 §6 **must not** be used.
The project does not define a composite Ed301 pairing with ML-DSA-44 or -65.

## Keys and encodings

Generate both components afresh for every composite key. Request 32 fresh
random bytes for the ML-DSA seed and separately 38 fresh random bytes for
the Ed301 seed. A failure in either component aborts the operation. Key
material must be dedicated to this pair (RFC 10073 §§3.1, 9.3). Never combine
existing standalone keys, split a composite key for standalone signing, or
reuse components across combinations. Import restores a complete pair and
checks the public values against any supplied seeds; an import routine cannot
detect whether a key was reused elsewhere.
The Ed301 component verifies over the representative on its own. This is
why key separation matters (RFC 10073 §9.2.3).

Concatenation is literal, with the ML-DSA component first (RFC 10073 §4).
There are no per-component lengths, separators or ASN.1 wrappers.

| Object | ML-DSA-87 | Ed301 | Total bytes |
| --- | ---: | ---: | ---: |
| Public key | 2592 | 38 | 2630 |
| Private key (seeds, not expanded keys) | 32 | 38 | 70 |
| Signature | 4627 | 76 | 4703 |

An AlgorithmIdentifier contains the project OID with **absent** parameters,
not NULL. The DER SubjectPublicKeyInfo (2654 bytes) carries the raw public key
in a BIT STRING with zero unused bits. The supported unencrypted PKCS#8
PrivateKeyInfo (92 bytes, version 0, no attributes) carries the raw 70 bytes
directly in its privateKey OCTET STRING, **without** an inner OCTET STRING.
This is the version-0 subset of OneAsymmetricKey; its optional public-key
field is not supported. X.509 signatureValue contains the raw signature in
a BIT STRING with zero unused bits. DER/PEM framing, encryption and
whole-file acceptance are separate layers (see [integration](../docs/INTEGRATION.md)).

## Signing and verification

Follow [RFC 10073 §§2.1–3.3](https://www.rfc-editor.org/rfc/rfc10073.html#section-2.1).
For a byte message M and an optional binary application context C (default
empty, maximum 255 bytes), build this byte string once:

```text
R = Prefix || Label || u8(length(C)) || C || SHAKE256(M, 64 bytes)
```

Here R is the 127–382 byte **message representative**, not the Ed301
commitment point. The length occupies exactly one byte, even when zero.
The component operations are independent:

- Pass R as a complete message to OpenSSL's **pure** ML-DSA-87 with its
  internal context set to Label. Do not select HashML-DSA, external μ,
  disabled message encoding or a test-entropy override.
- Sign R with the existing Ed301-EdDSA-v2 algorithm using its empty context.
  The application context is already inside R. Do not pass C or Label as
  the Ed301 context. This is not a new Ed301ph mode.

Publish the concatenated signature only after both operations succeed.
The ML-DSA component uses OpenSSL's normal randomized signing behaviour;
the composite need not repeat byte-for-byte for the same input.

Verification requires the exact widths above. Rebuild R, verify **both**
components with the same contexts as for signing, and accept only their
conjunction. Reject a lone component, malformed values, extra bytes or
internal failure. Callers must check for the exact EVP success value 1.

## Certificates and TLS

For X.509 and TLS use the empty outer application context; ML-DSA's internal
label remains mandatory. In OpenSSL 3.5 this is the TLS caller's contract.
OpenSSL 4 can also identify the TLS operation to the provider.
Apply [RFC 10073 §5.2](https://www.rfc-editor.org/rfc/rfc10073.html#section-5.2)
and normal RFC 5280 checks: if keyUsage is present, only digitalSignature,
nonRepudiation/contentCommitment, keyCertSign and cRLSign are allowed, and at
least one must be set. No key agreement or encryption with this key. The
provider is not a certificate policy engine. The integration helper checks
the extension on a certificate already identified as composite. Applications
also enforce trust, purposes, names, exact identifiers and chain policy.

The [IETF TLS composite draft, §2](https://datatracker.ietf.org/doc/html/draft-ietf-tls-composite-mldsa-00#section-2)
is a design reference, not a registration of Ed301. The new scheme uses only
TLS 1.3, the ordinary CertificateVerify input and one composite signature.
The [profile helper](../provider/include/ed301_composite.h) additionally
requires X301MLKEM1024 for key establishment. Standalone Ed301, ML-DSA-87
and raw X301 are not fallback choices. Do not confuse a resumed PSK handshake
with a new certificate authentication.

## Checks and boundaries

The [C tests](../provider-tests/provider_composite.c) exercise both
components, asymmetric key widths, contexts, key-file boundaries and usage.
The [independent framing check](../provider-tests/composite_oracle.py)
reconstructs R, checks the public [verification vector](../vectors/mldsa87-ed301-shake256.json)
and fresh signatures with the Python Ed301 reference and OpenSSL's native
ML-DSA-87. It does not provide an independent ML-DSA implementation.
It also checks the original application context after a rejected update
and the server and client CertificateVerify inputs from test handshakes.

The provider reports 149 security bits for compatibility with Ed301, not
a NIST category for the composite. When configured for
[security level 4](https://docs.openssl.org/3.5/man3/SSL_CTX_set_security_level/),
OpenSSL requires 192 bits and rejects this certificate.
