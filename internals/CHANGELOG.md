# Changelog

## [Unreleased]

## [0.8.3] - 2026-12-09

- Introduce shared visitor helpers for `serde` `Deserialize` impls [#7280](https://github.com/rust-bitcoin/rust-bitcoin/pull/7280)
- Impl `error::Error` on Rust 1.81+ [#7227](https://github.com/rust-bitcoin/rust-bitcoin/pull/7227)

## [0.8.2] - 2026-10-30

- Reject plus sign in `U256` and hex integer strings [#6974](https://github.com/rust-bitcoin/rust-bitcoin/pull/6974)

## [0.8.1] - 2026-10-12

- Add `track_caller` to `U256` ops [#7000](https://github.com/rust-bitcoin/rust-bitcoin/pull/7000)
- Restore `T: Eq` in `ArrayVec` `Eq` impl [#7002](https://github.com/rust-bitcoin/rust-bitcoin/pull/7002)

## [0.8.0] - 2026-10-08

This release introduced a bug in [#7002](https://github.com/rust-bitcoin/rust-bitcoin/pull/7002) - yanking.

- Start formally proving parts of the crate with Creusot [#6942](https://github.com/rust-bitcoin/rust-bitcoin/pull/6934)
- Sanitize `serde` size hints before allocating [#6919](https://github.com/rust-bitcoin/rust-bitcoin/pull/6919)
- Simplify `CapacityExceeded` error [#6929](https://github.com/rust-bitcoin/rust-bitcoin/pull/6929)
- Fix work and target conversion for small values [#6923](https://github.com/rust-bitcoin/rust-bitcoin/pull/6923)

## [0.7.0] - 2026-09-07

- Add `U256` type, moved from the private `include!` module duplicated in `units` and `bitcoin` [#6715](https://github.com/rust-bitcoin/rust-bitcoin/pull/6715)
- Add const-compatible `u64` to `u128` cast [#6835](https://github.com/rust-bitcoin/rust-bitcoin/pull/6835)

## [0.6.0] - 2026-07-07

### Deletions

- Remove unused or single-use types [#6339](https://github.com/rust-bitcoin/rust-bitcoin/pull/6339)
- Remove the now-unused `hex` dependency [#6490](https://github.com/rust-bitcoin/rust-bitcoin/pull/6490)
- Remove `internals::compact_size` module [#5374](https://github.com/rust-bitcoin/rust-bitcoin/pull/5374)
- Remove the unstable `hex-conservative` dependency [#6148](https://github.com/rust-bitcoin/rust-bitcoin/pull/6148)
- Remove `macros` module [#6340](https://github.com/rust-bitcoin/rust-bitcoin/pull/6340)
- Move `ToU64` to `bitcoin` [#6362](https://github.com/rust-bitcoin/rust-bitcoin/pull/6362)

### Improvements

- Implement `Serialize`/`Deserialize` for `ArrayVec` [#6099](https://github.com/rust-bitcoin/rust-bitcoin/pull/6099)
- Implement `ArrayVec::try_push` [#6193](https://github.com/rust-bitcoin/rust-bitcoin/pull/6193)
- Add `spare_capacity_mut` and `set_len` to `ArrayVec` [#6235](https://github.com/rust-bitcoin/rust-bitcoin/pull/6235)

## [0.5.0] - 2025-12-05

- Remove `doc_auto_cfg` [#5162](https://github.com/rust-bitcoin/rust-bitcoin/pull/5162)
- Move `impl_array_newtype` to `internals` [#5334](https://github.com/rust-bitcoin/rust-bitcoin/pull/5334)

## [0.4.2] - 2025-12-08

Yanking this release because it is on top of the to-be-yanked `v0.4.1`.

- Move `impl_array_newtype` to internals [#5334](https://github.com/rust-bitcoin/rust-bitcoin/pull/5334)

## [0.4.1] - 2024-10-18

This release violated semver rules, sorry - yanking.

- Add `hex-conservative` dependency
- Add `ArrayExt` [#4200](https://github.com/rust-bitcoin/rust-bitcoin/pull/4200)
- Add `compact_size::encoded_size_const` [#2931](https://github.com/rust-bitcoin/rust-bitcoin/pull/2931)
- Add `const_casts` module [#4743](https://github.com/rust-bitcoin/rust-bitcoin/pull/4743)
- Add `transparent_newtype` macro [#4281](https://github.com/rust-bitcoin/rust-bitcoin/pull/4281)
- Move `const_assert` to internals
- Add `SliceExt` [#4182](https://github.com/rust-bitcoin/rust-bitcoin/pull/4182)
- Abstract out "debug-print hex fields" using `WrapDebug` [#4088](https://github.com/rust-bitcoin/rust-bitcoin/pull/4088)

## Breaking changes

This release will be yanked because the following were included and are breaking changes:

- Bump MSRV to Rust 1.74.0 [#4926](https://github.com/rust-bitcoin/rust-bitcoin/pull/4926)
- Remove usage of `impl_from_infallible` in crates [#3859](https://github.com/rust-bitcoin/rust-bitcoin/pull/3859)
- Removed `impl_array_newtype` [#3544](https://github.com/rust-bitcoin/rust-bitcoin/pull/3544)

## [0.4.0] - 2024-09-18

- Introduce `ToU64` trait [#2929](https://github.com/rust-bitcoin/rust-bitcoin/pull/2929)
- Add macro `impl_to_hex_from_lower_hex ` [#3150](https://github.com/rust-bitcoin/rust-bitcoin/pull/3150)
- Fix bug in `ArrayVec::extend_from_slice` [#3272](https://github.com/rust-bitcoin/rust-bitcoin/pull/3272)
- Introduce `read_push_data_len()` and [#3293](https://github.com/rust-bitcoin/rust-bitcoin/pull/3293/)
- Introduce new `compact_size` module [#3259](https://github.com/rust-bitcoin/rust-bitcoin/pull/3259)

## [0.3.0] - 2024-03-24

- Bump MSRV to Rust version 1.56.1 [#2188](https://github.com/rust-bitcoin/rust-bitcoin/pull/2188)
- Implement custom `ArrayVec` that is `Copy` [#2287](https://github.com/rust-bitcoin/rust-bitcoin/pull/2287)

## 0.2.0 - 2023-06-20

- [Rename crate](https://github.com/rust-bitcoin/rust-bitcoin/pull/1885) to `bitcoin-internals`
- Add module to assist [alloc-free parse error handling](https://github.com/rust-bitcoin/rust-bitcoin/pull/1297)
- Move various macros here.

## 0.1.0 - 2023-03-08

Split this crate out from the [rust-bitcoin](https://github.com/rust-bitcoin/rust-bitcoin) crate.
For previous development history see the original
[CHANGELOG](https://github.com/rust-bitcoin/rust-bitcoin/blob/master/bitcoin/CHANGELOG.md) file.

[Unreleased]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.8.3...HEAD
[0.8.3]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.8.2...bitcoin-internals-0.8.3
[0.8.2]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.8.1...bitcoin-internals-0.8.2
[0.8.1]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.8.0...bitcoin-internals-0.8.1
[0.8.0]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.7.0...bitcoin-internals-0.8.0
[0.7.0]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.6.0...bitcoin-internals-0.7.0
[0.6.0]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.5.0...bitcoin-internals-0.6.0
[0.5.0]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.4.2...bitcoin-internals-0.5.0
[0.4.2]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.4.1...bitcoin-internals-0.4.2
[0.4.1]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.4.0...bitcoin-internals-0.4.1
[0.4.0]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.3.0...bitcoin-internals-0.4.0
[0.3.0]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.2.1...bitcoin-internals-0.3.0
[0.2.1]: https://github.com/rust-bitcoin/rust-bitcoin/compare/bitcoin-internals-0.2.0...bitcoin-internals-0.2.1
