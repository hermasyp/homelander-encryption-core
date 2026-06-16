# Homelander Encryption Core

Shared protocol contract for the Homelander mobile encryption POC.

This repo contains the shared Rust crypto implementation consumed from Go via
cgo and from Flutter via Dart FFI. The FFI surface intentionally uses a compact
JSON command API for the POC so the Go and Flutter bindings call the same Rust
operations without maintaining duplicated crypto code.

## POC Contract

- Envelope format: JSON { v: 1, data: base64url(nonce|ciphertext|tag) }
- AAD format: METHOD|PATH|QUERY|TS|NONCE|SESSION_ID
- Signature canonical: METHOD|PATH|QUERY|TS|NONCE|SHA256(envelope_bytes)
- Signature algorithm: HMAC-SHA256
- Proof algorithm: Ed25519
- Session derivation: X25519 Unified Model + HKDF-SHA256
- Body crypto: AES-256-GCM

## Planned Rust Layout

- crates/core: canonical encoding, body hash, AES-GCM, HMAC, key derivation,
  Ed25519/X25519 primitives.
- crates/ffi-c: C ABI for Go cgo binding.
- crates/ffi-flutter: flutter_rust_bridge API surface.
- vectors/test-vectors.json: regression vectors consumed by all bindings.

## Build

make vectors-test
make go-binding
make android

Android shared objects are written to
`flutter-binding/android/src/main/jniLibs/{arm64-v8a,x86_64}`.
