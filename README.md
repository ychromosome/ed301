# Ed301-EdDSA and X301

Experimental digital signatures (Ed301-EdDSA) and key exchange (X301) over a
301-bit prime field, with Rust implementations and OpenSSL providers. The
algorithms are not standardized and not intended for production use.

**Author:** Martin Wolf. **Co-authors:** OpenAI ChatGPT and Anthropic Claude
(AI assistants). See [NOTICE](NOTICE).

## Overview

- **Ed301-EdDSA-v2:** deterministic EdDSA-style signatures with SHAKE256;
  38-byte seeds and public keys, 76-byte signatures, binary contexts of 0–255
  bytes. [Specification](specifications/Ed301-EdDSA-v2.md).
- **MLDSA87-Ed301-SHAKE256:** separate experimental composite signature.
  Requires **both** ML-DSA-87 and Ed301-EdDSA-v2. Uses dedicated keys, not a
  wrapper for an existing Ed301 key. [Private profile and RFC 10073 mapping](specifications/MLDSA87-Ed301-SHAKE256.md).
- **X301-v2:** raw Diffie–Hellman on the Montgomery form; 38-byte secrets and
  public values, strictly canonical peer inputs, a full 301-step ladder and
  mandatory all-zero rejection. [Specification](specifications/X301-v2.md).
- **Rust cores:** `no_std`, `#![forbid(unsafe_code)]`.
- **OpenSSL providers** for OpenSSL 3.5 and 4.0: key management, signatures,
  key exchange, DER/PEM codecs and TLS 1.3, including the `X301MLKEM1024`
  hybrid with ML-KEM-1024. [Integration](docs/INTEGRATION.md).

Ed301 and raw X301 are classical, not post-quantum. X301 output is raw DH
material and needs a KDF and authentication around it. The optional
composite signature and the X301MLKEM1024 exchange are separate choices.
The [explicit TLS 1.3 policy](provider/include/ed301_composite.h) selects
both without fallback; loading a module alone does not enforce that policy.

## The curve

`a·x² + y² = 1 + d·x²·y²` over `F_p`:

The field prime is `p = 2^301 − 2^89 + 907` and `d = −301`. The first
candidate to pass the [selection rule](docs/MATHEMATICS.md) was
`a = 247399²` at counter `c = 246492`.

### SafeCurves comparison

**Ed301 passes all 10 computed categories.** The selection process is
assessed separately. The recorded script result is `verify-safecurve = False`.

| Property | Ed25519 | P-256 | **Ed301-v2** | P-384 | Ed448 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Field size (bits) | 255 | 256 | **301** | 384 | 448 |
| Prime subgroup (bits) | 253 | 256 | **300** | 384 | 446 |
| Cofactor · curve / twist | 8 / 4 | 1 / 34,905 | **4 / 4** | 1 / 1 | 4 / 4 |
| Embedding index · curve / twist | 6 / 1 | 3 / 2 | **4 / 2** | 14 / 1 | 2 / 4 |
| Rho · curve | 125.8 | 127.8 | **149.3** | 191.8 | 222.8 |
| Rho · twist | 126.3 | 120.3 | **149.3** | 191.8 | 222.8 |
| Joint estimate | 124.3 | 120.3 | **148.3** | 191.8 | 221.8 |
| CM field discriminant (bits) | 255 | 258 | **290** | 386 | 448 |
| Montgomery ladder | Yes | No | **Yes** | No | Yes |
| Completeness test | Yes | No | **Yes** | No | Yes |
| Elligator 2 applicable | Yes | No | **Yes** | No | Yes |
| Rigidity | Fully rigid | Manipulatable | **Somewhat rigid¹** | Manipulatable | Fully rigid |

¹ [Provisional project assessment](math/safecurves/RIGIDITY.md), **not a pass**
or a SafeCurves listing. No independent review has confirmed this classification.
The [verification input](math/safecurves/ed301/rigid) remains `unassessed`.

Rho and joint estimates are log₂ operation counts, not measured runtimes.
The embedding index is (prime subgroup order − 1) / embedding degree.
The [SafeCurves tables](https://safecurves.cr.yp.to/index.html) use Curve25519
for the curve underlying Ed25519 and Ed448-Goldilocks for Ed448. These are
curve criteria, not ratings of signature schemes or implementations.

[Ed301 results, comparison sources and reproduction](math/safecurves/) ·
[Endomorphism ring comparison](docs/ENDOMORPHISMS.md) ·
[Prime certificates](math/certificates/)

## Performance

These measurements used the [portable H4 build](https://github.com/ychromosome/ed301/tree/578c6d8948ae65d19036c21ca6c2a217135553bb)
on 12 December 2026, before the final v0.3 provider changes. Times are
medians of batch means on an AMD Ryzen 9 5950X, one thread pinned to CPU 2.

| Operation | OpenSSL 3.5.8 (µs) | OpenSSL 4.0.3 (µs) |
| --- | ---: | ---: |
| Ed301 · sign | 23.1 | 23.1 |
| Ed301 · verify with a reused key | 49.3 | 49.1 |
| Ed301 · import a public key and verify once | 92.9 | 92.7 |
| ML-DSA-87 + Ed301 · sign | 928.3 | 899.5 |
| ML-DSA-87 + Ed301 · verify | 273.3 | 270.7 |
| X301 · derive a shared secret | 54.7 | 54.3 |
| X301MLKEM1024 · encapsulate | 96.9 | 109.5 |
| X301MLKEM1024 · decapsulate | 86.6 | 104.7 |
| TLS 1.3 · Ed301 with X301MLKEM1024 | 650.9 | 677.6 |

The signature rows use 64-byte messages and include EVP initialization.
Ed301 prepares a verification table once per public key. Signing hashes
the message twice: for 1 MiB, Ed301 took 4.12 ms on OpenSSL 3.5.8 and
4.13 ms on 4.0.3.

Key exchange uses prepared contexts. The full TLS handshake includes both
endpoints in memory, without network latency.
See [benchmark commands and earlier comparisons](docs/BENCHMARKS.md).

## Repository layout

| Path | Contents |
| --- | --- |
| `specifications/` | Byte-level specifications for Ed301, X301 and the composite signature |
| `docs/` | [Mathematics](docs/MATHEMATICS.md), [OpenSSL integration](docs/INTEGRATION.md), [benchmarks](docs/BENCHMARKS.md) |
| `math/` | Parameter file, selection rule and search tools, certificates, verification scripts |
| `rust/crates/` | `ed301-eddsa` (signatures) and `x301` (key exchange) |
| `rust/vendor/` | Patched forks of `crypto-bigint` and `cpufeatures` |
| `rust/performance/`, `benchmarks/` | Benchmark harnesses and runner |
| `rust/secret-taint/`, `rust/x301-secret-taint/` | Valgrind secret-taint harnesses |
| `provider/`, `provider-tests/` | OpenSSL providers and their C test suite |
| `reference/`, `tests/` | Python reference implementations and their tests |
| `vectors/` | Test vectors |
| `tools/` | Generators for embedded constants and test vectors |

## Building and testing

Requirements: Rust 1.91 or later, Python 3.10 or later, gcc, OpenSSL 3.5
(from 3.5.7) or 4.0 (from 4.0.1) with headers and CLI, and access to crates.io
or a populated Cargo cache. Valgrind with its headers is
needed for the taint harnesses, libsodium with its headers for the benchmarks.

```sh
# Rust cores
cd rust
cargo test --release --locked
cargo test --release --locked --features sign-self-verify
cargo test --release --locked --manifest-path crates/x301/Cargo.toml
cd ..

# Python references
python3 -B -m unittest discover -s tests

# OpenSSL providers: ten module builds, C tests and composite verification
python3 -I provider-tests/run.py --workdir /tmp/ed301-provider

# Secret-dependent branches and memory accesses, under Valgrind
python3 -I rust/run_secret_taint.py

# Separate test build for the retained composite seed, using the suite above
python3 -I provider-tests/run_o5_focused.py --openssl-prefix /usr \
    --provider-workdir /tmp/ed301-provider --workdir /tmp/ed301-o5
```

Three vector sets follow external test patterns: a 1024-case signing KAT in
the layout of libsodium's `test/default/sign.c`, Ed301 verification cases in
Wycheproof's `eddsa_verify` format (every bit of `R` flipped with a recomputed
`S`, special `r`/`s` values), and 508 X301 cases in Wycheproof's `xdh_comp`
categories (special values of the RFC 7748 ladder variables for `k = 2 … 9`,
edge-case shared secrets, special public and private keys).
`tools/generate_external_pattern_vectors.py` regenerates them; the X301 set
needs PARI/GP.

## Security notes

### Known limits of v0.3

This release is experimental and unsuitable for production. The composite
is a private profile based on RFC 10073 and is not registered there.
O-5 remains open. Constant-time execution has not been established for the
whole chain. Memcheck reports remain in OpenSSL's ML-DSA key import and
signing and in Base64 encoding during unencrypted private PEM export.
See the [integration guide](docs/INTEGRATION.md) for export options.

v0.3 identifies this source release, not the version of every component.
The OpenSSL modules report their Cargo package version (0.2.0); the Rust
cores are 0.1.0. The v2 suffix identifies the algorithm generation.

The `--ed301-bmi` switch is for nonportable x86-64 tests only. Modules
built with it are unsupported in v0.3. They require BMI1 and BMI2 and do
not check CPU support at runtime (O-8 remains open).

### Scope of the checks

- The Rust cores are designed to avoid secret-dependent branches and
  memory accesses. The [Valgrind checks](rust/README.md#security-properties)
  cover the tested builds and inputs, not the composite provider or OpenSSL.
- Public-key import and signature verification run in variable time on
  public data only.
- Secret values are zeroized by their owning types; temporary copies made by
  the compiler or inside dependencies are not guaranteed to be erased.
- No independent third-party audit is claimed.

## License

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and the
[third-party notices](rust/THIRD_PARTY_NOTICES.md).
