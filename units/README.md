# Bitcoin Units

This crate provides basic Bitcoin numeric units such as `Amount`.

## `bitcoin-units v0.3.0`

This is the start of the `v1.0.0` release candidate cycle. We will
endeavour to not release breaking changes unless totally necessary and
will honour semver rules as usual. From this release forward we will
semver trick as possible in subsequent releases to assist downstream
users testing these releases.

Thanks for your patience and help.

## Arithmetic

The unit types do not all handle arithmetic errors the same way. This is deliberate, overflow in
an amount is far more dangerous than overflow anywhere else.

### `Amount` and `SignedAmount`

Arithmetic on amounts never panics and never wraps. The operators (`+`, `-`, `*`, `/`, `%`) return
a [`NumOpResult`] that is an error if the operation overflowed, divided by zero, or produced a
value outside of the valid range of the type. The same is true for the operators that combine
different units (`FeeRate * Weight`, `Amount / Weight`, and `Amount / FeeRate`).

`NumOpResult` implements the operators too, so operations can be chained and the error handled
once at the end. Amounts are summed into a `NumOpResult` as well.

Division and remainder by a non-zero integer (`NonZeroU64`, `NonZeroI64`) cannot fail and return
the amount directly.

### All other types

`Weight`, `FeeRate`, `BlockHeight`, `BlockHeightInterval`, `BlockMtp`, `BlockMtpInterval`, and
`Work` behave the same as the integer types in the standard library. Overflow panics in debug
builds and wraps in release builds, division by zero always panics.

### Explicit methods

When the operators are not what you want most types provide `checked_*` methods that return
`None` on error, and some provide `saturating_*` methods as well.

If performance is more important than protection against overflow you can opt out by converting
to an integer (e.g. with `Amount::to_sat`) and doing the arithmetic on that.

### Example

```rust
use bitcoin_units::{Amount, FeeRate, Weight};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = Amount::from_sat_u32(100_000);
    let spend = Amount::from_sat_u32(60_000);
    let fee = FeeRate::from_sat_per_vb_u32(2) * Weight::from_vb_unchecked(150);

    let change = (input - spend - fee).into_result()?;
    assert_eq!(change, Amount::from_sat_u32(39_700));
    assert!((spend - input).is_error());

    let weight = Weight::from_wu(400) + Weight::from_wu(100);
    assert_eq!(weight, Weight::from_wu(500));
    assert_eq!(weight.checked_mul(u64::MAX), None);
    assert_eq!(weight.saturating_mul(u64::MAX), Weight::MAX);
    Ok(())
}
```

[`NumOpResult`]: https://docs.rs/bitcoin-units/latest/bitcoin_units/enum.NumOpResult.html
