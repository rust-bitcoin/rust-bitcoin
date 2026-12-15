# Coding Policy for `rust-bitcoin`

We have various `rust-bitcoin` specific coding styles and conventions that are
grouped here loosely under the term 'policy'. These are things we try to adhere
to but that you should not need to worry too much about if you are a new
contributor. Think of this as a place to collect group knowledge that exists in
the various PRs over the last few years.

## Table of Contents

- [Import statements](#import-statements)
- [Re-exports](#re-exports)
  - [pub extern crates](#pub-extern-crates)
  - [Special treatment of `bitcoin`, `primitives`, `units`](#special-treatment-of-bitcoin-primitives-units)
  - [Usage of re-exports](#usage-of-re-exports)
- [Consistent Exports (P-CONSISTENT-EXPORTS)](#consistent-exports-p-consistent-exports)
- [Return `Self`](#return-self)
- [Errors](#errors)
  - [`From<Infallible>` (P-ERROR-INFALLIBLE)](#frominfallible-p-error-infallible)
  - [No `From` impls on error types (P-ERROR-FROM)](#no-from-impls-on-error-types-p-error-from)
  - [`source` (P-ERROR-SOURCE)](#source-p-error-source)
- [`expect` messages](#expect-messages)
- [Rustdocs](#rustdocs)
  - [Links](#links)
  - [Examples](#examples)
- [Derives](#derives)
- [Attributes](#attributes)
- [BIP References](#bip-references)
  - [Exceptions](#exceptions)
- [Arbitrary Implementations (P-ARBITRARY)](#arbitrary-implementations-p-arbitrary)
- [Decoder Implementations (P-DECODERS)](#decoder-implementations-p-decoders)
- [Default Values (P-DEFAULT-CHANGE)](#default-values-p-default-change)
- [Licensing](#licensing)

## Import statements

We use the following style for import statements, see
(https://github.com/rust-bitcoin/rust-bitcoin/discussions/2088) for the discussion that led to this.

```rust
// Modules first, as they are part of the project's structure.
pub mod aa_this;
mod bb_private;
pub mod cc_that;

// Private imports, rustfmt will sort and merge them correctly.
use crate::aa_this::{This, That};
use crate::bb_that;

// Public re-exports.
#[rustfmt::skip] // Keeps public re-exports separate, because of this we have to sort manually.
pub use {
    crate::aa_aa_this,
    crate::bb_bb::That,
}

// Avoid wildcard imports, except for 3 rules:

// Rule 1 - test modules.
#[cfg(test)]
mod tests {
    use super::*; // OK
}

// Rule 2 - enum variants.
use LockTime::*; // OK

// Rule 3 - opcodes.
use opcodes::all::*; // OK

// Finally here is an example where we don't allow wildcard imports:
use crate::prelude::*; // *NOT* OK
use crate::prelude::{DisplayHex, String, Vec} // OK
```

## Re-exports

Types should _not_ be re-exported unless it is _really_ helpful. I.e., we considered re-exporting
types from modules where they appear in the public API but decided against it.

### pub extern crates

Any crate `foo` which exposes a type from crate `bar` MUST publicly re-export `bar` crate at the
root.


For example:

```rust
/// Re-export the `hex-conservative` crate.
pub extern crate hex;
```

Note, can use this exact doc format.

### Special treatment of `bitcoin`, `primitives`, `units`

`bitcoin`, `primitives`, and `units` should each be a superset of the crates below.

E.g for any `units::Foo`, there will be a `primitives::Foo`, and `bitcoin::Foo`. This goes for all
types and modules.

This makes `bitcoin` a facade over `primitives` and `units`, so its API stays continuous while code
moves into the smaller crates. The mirrored paths do not replace the crate re-exports required by
[pub extern crates](#pub-extern-crates): `primitives` also re-exports `units`, and `bitcoin`
re-exports `primitives`.

For these three crates:

- Non-error re-exports use `doc(inline)`.
- Error re-exports use `doc(no_inline)`.
- Error types that are directly in the API are re-exported.
- Other error types are available in an `error` module.

For example in `units`:

```rust

pub mod foo {
    // SomeError is 'directly' in the API but FooError is not.
    pub use self::error::SomeError;

    /// A FooBar type.
    pub struct FooBar { ... };

    /// Some function.
    pub fn some_function() -> SomeError {
        // Example error logic
        SomeError::Foo(FooError { ... })
    }

    pub mod error {
        /// Example error used 'directly' in the public API.
        pub enum SomeError { ... };

        /// Abstracts the details of a foo-related error.
        pub struct FooError { ... };
    }
}
```

Then in `primitives` (and in `bitcoin`) in `lib.rs`:

```rust
#[doc(inline)]
pub use units::{foo, FooBar};
#[doc(no_inline)]
pub use units::foo::SomeError;
```

### Usage of re-exports

In rust-bitcoin, prefer importing a type from the lowest crate we already depend on that exports
it, e.g. `use units::Foo` over `use crate::Foo`. Existing imports need not be converted.

In projects using rust-bitcoin, import through the re-exports of the crate you depend on, e.g.
`use bitcoin::Foo`.

## Consistent Exports (P-CONSISTENT-EXPORTS)

Root package exports and module exports should remain consistent in stable crates. Once a type, function, or module is publicly exported, removing or changing its visibility in a later version is a breaking change. Carefully consider what should be part of the public API.

## Return `Self`

Use `Self` as the return type instead of naming the type. When constructing the return value use
`Self` or the type name, whichever you prefer.

```rust
/// A counter that is always smaller than 100.
pub struct Counter(u32);

impl Counter {
    /// Constructs a new `Counter`.
    pub fn new() -> Self { Self(0) }

    /// Returns a counter if it is possible to create one from x.
    pub fn maybe(x: u32) -> Option<Self> {
        match x {
            x if x >= 100 => None,
            c => Some(Counter(c)),
        }
    }
}

impl TryFrom<u32> for Counter {
    type Error = TooBigError;

    fn try_from(x: u32) -> Result<Self, Self::Error> {
        if x >= 100 {
            return Err(TooBigError);
        }
        Ok(Counter(x))
    }
}
```

When constructing the return value for error enums use `Self`.

```rust
impl From<foo::Error> for LongDescriptiveError {
    fn from(e: foo::Error) -> Self { Self::Foo(e) }
}
```

## Errors

Return as much context as possible with errors e.g., if an error was encountered parsing a string
include the string in the returned error type. If a function consumes costly-to-compute input
(allocations are also considered costly) it should return the input back in the error type.

More specifically an error should

- be `non_exhaustive` unless we _really_ never want to change it.
- have private fields unless we are very confident they won't change.
- derive `Debug, Clone, PartialEq, Eq`. Do not derive `Copy` unless you have to.
- implement Display using `write_err!()` macro if a variant contains an inner error source.
- have `Error` suffix on error types (structs and enums).
- not have `Error` suffix on enum variants.
- implement `Error` through the `impl_std_error!()` macro if they are public.
- have messages in lower case, except for proper nouns and variable names.
- implement `From<Infallible>`, see [P-ERROR-INFALLIBLE](#frominfallible-p-error-infallible).
- destructure `self` in `source` when it returns `None`, see [P-ERROR-SOURCE](#source-p-error-source).

```rust
/// Documentation for the `Error` type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]  // Add liberally; if the error type may ever have new variants added.
pub enum Error {
    /// Documentation for variant A.
    A,
    /// Documentation for variant B.
    B,
}

impl From<Infallible> for Error {
    fn from(never: Infallible) -> Self { match never {} }
}
```

All errors that live in an `error` module (eg, `foo/error.rs`) and appear in a public function in
`foo` module should be available from `foo` i.e., should be re-exported from `foo/mod.rs`.

### `From<Infallible>` (P-ERROR-INFALLIBLE)

All public error types should implement `From<Infallible>` to allow callers to seamlessly convert an operation that can never fail into one that is structurally designed to handle errors.

[`Infallible`](https://doc.rust-lang.org/std/convert/enum.Infallible.html) is a "temporary" (years long) type system hack which should hopefully be replaced in the future by [a rust language feature](https://github.com/rust-lang/rfcs/blob/master/text/1216-bang-type.md). Implementing `Infallible` on rust-bitcoin errors allows callers to take advantage now and avoid orphan rule issues.

### No `From` impls on error types (P-ERROR-FROM)

Do not implement `From<SubError> for Error` on error types. These `From` impls become a permanent part of the public API, limiting our ability to change error types later. They also:

- Hide error construction sites, making it impossible to grep for where a specific error variant is created.
- Encourages errors to propagate without identifying which operation produced them.
- Make type inference harder, particularly when multiple conversion layers are involved.

Instead of relying on `From`-based `?` propagation, explicitly map one error into another:

```rust
// Relies on `From` impl buried in `?`:
let value = computation()?;
// Explicit about the conversion:
let value = computation().map_err(ParseError::Computation)?;
```

Note `From<Infallible>` is the exception to this rule, see [P-ERROR-INFALLIBLE](#frominfallible-p-error-infallible).

### `source` (P-ERROR-SOURCE)

When `source` returns `None`, destructure `self` first, so that when adding a field later, it fails to compile and nobody forgets to update `source`.

```rust
internals::impl_std_error! {
    impl error::Error for Error {
        fn source(&self) -> Option<&(dyn error::Error + 'static)> {
            let Self { input: _, bits: _ } = self;
            None
        }
    }
}
```

## `expect` messages

With respect to `expect` messages, they should follow the
[Rust standard library guidelines](https://doc.rust-lang.org/std/option/enum.Option.html#recommended-message-style).
More specifically, `expect` messages should be used to describe the reason
you expect the operation to succeed.
For example, this `expect` message clearly states why the operation should succeed:

```rust
/// Serializes the public key to bytes.
pub fn to_bytes(self) -> Vec<u8> {
    let mut buf = Vec::new();
    self.write_into(&mut buf).expect("vecs don't error");
    buf
}
```

Also note that `expect` messages, as with all error messages, should be lower
case, except for proper nouns and variable names.

<details>
<summary>The details on why we chose this style</summary>

According to the [Rust standard library](https://doc.rust-lang.org/std/error/index.html#common-message-styles),
there are two common styles for how to write `expect` messages:

- using the message to present information to users encountering a panic
  ("expect as error message"); and
- using the message to present information to developers debugging the panic
  ("expect as precondition").

We opted to use the "expect as precondition" since it clearly states why the
operation should succeed.
This may be better for communicating with developers, since they are the target
audience for the error message and `rust-bitcoin`.

If you want to know more about the decision error messages and expect messages,
please check:

- https://github.com/rust-bitcoin/rust-bitcoin/issues/2913
- https://github.com/rust-bitcoin/rust-bitcoin/issues/3053
- https://github.com/rust-bitcoin/rust-bitcoin/pull/3019
</details>

## Rustdocs

Be liberal with references to BIPs or other documentation; the aim is that devs can learn about
Bitcoin by hacking on this codebase as opposed to having to learn about Bitcoin first and then start
hacking on this codebase. Consider the following format, not all sections will be required for all types.


```rust
/// The Bitcoin foobar.
///
/// Contains all the data used when passing a foobar around the Bitcoin network.
///
/// <details>
/// <summary>FooBar Original Design</summary>
///
/// The foobar was introduced in Bitcoin x.y.z to increase the amount of foo in bar.
///
/// </details>
///
/// ### Relevant BIPs
///
/// * [BIP-XXXX - FooBar in Bitcoin](https://github.com/bitcoin/bips/blob/master/bip-xxxx.mediawiki)
pub struct FooBar {
    /// The version in use.
    pub version: Version
}
```

Do use rustdoc subheadings. Do put an empty newline below each heading e.g.,

```rust
impl FooBar {
    /// Constructs a `FooBar` from a [`Baz`].
    ///
    /// # Errors
    ///
    /// Returns an error if `Baz` is not ...
    ///
    /// # Panics
    ///
    /// If the `Baz`, converted to a `usize`, is out of bounds.
    pub fn from_baz(baz: Baz) -> Result<Self, Error> {
        ...
    }
}
```

Note usage of third person instead of imperative.

Good: `/// Calculates the distance to the moon.`
Bad: `/// Calculate the distance to the moon.`

Add Panics section if any input to the function can trigger a panic.

Generally we prefer to have non-panicking APIs but it is impractical in some cases. If you're not
sure, feel free to ask. If we determine panicking is more practical it must be documented. Internal
panics that could theoretically occur because of bugs in our code must not be documented.

Follow the rustdoc recommendation for warnings and wrap them in a
[warning block](https://doc.rust-lang.org/rustdoc/how-to-write-documentation.html#adding-a-warning-block).

```rust
/// <div class="warning">
///
/// This function is inefficient.
///
/// </div>
pub const fn hash_unoptimized(bytes: &[u8]) -> Self {
    ...
}
```

Example code within the rustdocs should compile and lint with `just lint` without any errors or
warnings.

### Links

We favor links at the bottom of the docs section:

```rust
    /// it is a real Taproot script spend (and not some other kind of output contrived
    /// to have a Taproot-shaped witness). See [BIP-0341] in particular footnote 7, for
    /// more information.
    ///
    /// [BIP-0341]: <https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki>
```

## Derives

We try to use standard set of derives if it makes sense:

```
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Foo {
    Bar,
    Baz,
}
```

For types that should not form a total or partial order, or that technically do but it does not
make sense to compare them semantically, consider carefully before deriving `PartialOrd` or `Ord`.
While deterministic sorting is useful for use with collections (e.g. `BTreeMap`), it bakes the
enum variant order into the public API. Adding enum variants in the middle changes discriminants
and breaks compatibility.

For error types you likely want to use `#[derive(Debug, Clone, PartialEq, Eq)]`.

See [Errors](#errors) section.

## Attributes

- `#[track_caller]`: Used on functions that panic on invalid arguments
  (see https://rustc-dev-guide.rust-lang.org/backend/implicit-caller-location.html)

- `rust_version!`: Used to guard code that should only be built in if the toolchain is
  compatible. The macro is generated at build time by `internals/build.rs` and covers every
  version from the crate MSRV up to the toolchain doing the compiling.

    ```rust
    bitcoin_internals::rust_version! {
        if >= 1.78 {
            // Code that needs Rust 1.78 or later.
        } else {
            // Fallback for older toolchains.
        }
    }
    ```

- Use stacked attributes over `#[cfg(all(...))]` when a simple conjunction applies to the same item.

    Good:
    ```rust
    #[cfg(feature = "alloc")]
    #[cfg(feature = "hex")]
    ```
    Bad:
    ```rust
    #[cfg(all(feature = "alloc", feature = "hex"))]
    ```

## BIP References

When referring to Bitcoin Improvement Proposals (BIPs) in documentation, comments, and error messages, use the standardized notation `BIP-XXXX` where `XXXX` is the 4-digit BIP number with leading zeros.

### Examples

- Correct: `BIP-0032`, `BIP-0341`, `BIP-0014`
- Incorrect: `BIP32`, `BIP 341`, `Bip14`, `bip_341`

### Exceptions

Module names, function names, variable names, and file names must keep their existing lowercase/underscore format. Do not rename them to match the formal BIP style:
- Module names: `bip32`, `bip152` (keep lowercase)
- Function names: `bip32_derivation`, `bip_341_tests` (keep existing format)

## Arbitrary Implementations (P-ARBITRARY)

Public types should implement the `Arbitrary` trait when a package has an `arbitrary` feature. This ensures helpful fuzz types for users to fuzz their own types built on the primitives exported by rust-bitcoin.

## Decoder Implementations (P-DECODERS)

Public decoder types defined with `bitcoin-consensus-encoding` follow standard conventions to ensure consistent API design for encoding/decoding infrastructure across the library.

1. **`Default`** - Decoders should have a default constructor.
2. **`new()` method** - Decoders should provide an explicit `new()` constructor method.

## Default Values (P-DEFAULT-CHANGE)

Default values should not change between versions, as this is a breaking change.

## Licensing

We use SPDX license tags, all files should start with

```
// SPDX-License-Identifier: CC0-1.0
```
