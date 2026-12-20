# Changelog

## [Unreleased]

- BIP-0380: Add `PublicKeyExpression` for compressed, uncompressed, and BIP-0386 x-only public keys
  with an optional key origin. Supports parsing, canonical formatting, and string serde.
- Add `bip32::EncodedXpub` and `bip32::EncodedXpriv` to preserve arbitrary extended-key version
  bytes in binary, Base58Check, and serde round trips without assigning them script semantics.
- BREAKING: Remove `bip32::KeySource` in favor of `bip32::KeyOrigin`. Replace `(fingerprint, path)`
  construction with `KeyOrigin { fingerprint, path }` and `.0`/`.1` access with `.fingerprint`/`.path`.
  The serde tuple representation is unchanged.
- Make `Xpriv` debug formatting redact the private-key field consistently with and without `std`.
- Add checked `XprivParts`/`XpubParts` construction, xkey metadata getters, and a `secp256k1` crate re-export.
- BREAKING: Make `Xpriv`/`Xpub` fields private; use metadata getters, checked `from_parts` construction,
  and `to_parts` for raw-key access.
- BIP-0380: Support `xpub` and `tpub` in `PublicKeyExpression`, with an optional origin, fixed
  derivation steps, and an optional wildcard.
- BIP-0380: Add `SecretKeyExpression` for WIF, `xprv`, and `tprv` keys. Secret export is explicit
  via `display_secret()` and debug output is redacted. Conversion to `PublicKeyExpression` derives
  through the last fixed hardened step and preserves the remaining suffix and wildcard.

## [0.1.0] - 2026-05-28

- Split relative and absolute `bip32` derivation paths [#6232](https://github.com/rust-bitcoin/rust-bitcoin/pull/6232)
- Validate master key seed length [#6212](https://github.com/rust-bitcoin/rust-bitcoin/pull/6212)
- Make child number a newtype `ChildNumber(u32)` [#6192](https://github.com/rust-bitcoin/rust-bitcoin/pull/6192)
- Move `bip32` module to key-expression crate [#6009](https://github.com/rust-bitcoin/rust-bitcoin/pull/6009)

## 0.0.0 - Initial dummy release

- Empty crate to reserve the name on crates.io

[Unreleased]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-key-expression-0.1.0...HEAD
[0.1.0]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-key-expression-0.0.0...bitcoin-key-expression-0.1.0
