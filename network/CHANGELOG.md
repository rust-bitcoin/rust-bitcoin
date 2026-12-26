# Changelog

## [Unreleased]

## [2.0.0] - 2026-12-22

- BREAKING: Remove the `derive` feature from the `serde` dependency.
- Add Testnet5 network support (`TestnetVersion::V5`).
- Re-export the `arbitrary` crate behind the `arbitrary` feature.
- `ParseNetworkError` now implements `Error` in no_std builds (Rust ≥1.81).

## [1.0.0] - 2026-06-02

No major change since initial release.

## 0.1.0 - Initial release

This is, and should remain, a very simple crate.

Currently provides:

- `Network`
- `NetworkKind`
- `TestnetVersion`

[Unreleased]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-network-kind-2.0.0...HEAD
[2.0.0]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-network-kind-1.0.0...bitcoin-network-kind-2.0.0
[1.0.0]: https://github.com/rust-bitcoin/rust-bitcoin/releases/tag/bitcoin-network-kind-1.0.0
