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

| Parameter | Value |
| --- | --- |
| `p` | `2^301 − 2^89 + 907` |
| `a`, `d` | `247399²`, `−301` |
| Order | `4q`, `q` prime of 300 bits |
| Twist order | `4q_t`, `q_t` prime of 299 bits |
| Generic attack cost | about `2^149.3` group operations (Pollard rho) |

The first candidate to pass the signed selection rule was `a = 247399²`
at counter `c = 246492`. See the [certificates and verification tools](math)
and [selection criteria](docs/MATHEMATICS.md).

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

Requirements: Rust 1.91 or later, Python 3.10 or later, gcc, OpenSSL 3.5.7+
or 4.0.1+ with headers, and access to crates.io. Valgrind with its headers is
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
```

Three vector sets follow external test patterns: a 1024-case signing KAT in
the layout of libsodium's `test/default/sign.c`, Ed301 verification cases in
Wycheproof's `eddsa_verify` format (every bit of `R` flipped with a recomputed
`S`, special `r`/`s` values), and 508 X301 cases in Wycheproof's `xdh_comp`
categories (special values of the RFC 7748 ladder variables for `k = 2 … 9`,
edge-case shared secrets, special public and private keys).
`tools/generate_external_pattern_vectors.py` regenerates them; the X301 set
needs PARI/GP.

## Performance

See [benchmark commands and historical results](docs/BENCHMARKS.md).
Compare fresh and reused keys separately: Ed301 prepares a verification
table once per key and hashes the entire message twice when signing.

## Security notes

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
