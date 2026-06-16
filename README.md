# Homelander Encryption Core

Shared protocol contract for the Homelander mobile encryption POC.

The uploaded plan targets one Rust crypto implementation consumed from Go via
cgo and Flutter via flutter_rust_bridge. This machine does not currently have a
Rust toolchain installed, so this repo is prepared as the standalone core repo
with canonical vectors and Rust crate skeleton. The runnable POC in the Go and
Flutter repos uses native fallback implementations that follow the same envelope
and signing contract.

## POC Contract

- Envelope format: JSON { v: 1, data: base64url(nonce|ciphertext|tag) }
- AAD format: METHOD|PATH|QUERY|TS|NONCE|SESSION_ID
- Signature canonical: METHOD|PATH|QUERY|TS|NONCE|SHA256(envelope_bytes)
- Signature algorithm in the runnable fallback: HMAC-SHA256
- Body crypto in the runnable fallback: AES-256-GCM

## Planned Rust Layout

- crates/core: canonical encoding, body hash, AES-GCM, HMAC, key derivation,
  Ed25519/X25519 primitives.
- crates/ffi-c: C ABI for Go cgo binding.
- crates/ffi-flutter: flutter_rust_bridge API surface.
- vectors/test-vectors.json: regression vectors consumed by all bindings.

## Verification

Rust is blocked until rustc/cargo are installed on this host.

