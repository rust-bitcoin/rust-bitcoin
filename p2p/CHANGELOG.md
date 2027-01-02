# Changelog

## [Unreleased]

- Deduplicate transaction indices in `BlockTransactionsRequest::from_unsorted_indices` before differential encoding.
- Ignore entries with a reserved or invalid address when decoding an `AddrV2Payload` instead of failing the whole payload.

## 0.1.0 - 2025-05-27

* Initial release of the `github.com/rust-bitcoin/rust-bitcoin/p2p` crate as `bitcoin-p2p-messages`.
