// SPDX-License-Identifier: CC0-1.0

// Module implements standardized serde-specific trait methods.
#![allow(missing_docs)]
#![allow(clippy::trivially_copy_pass_by_ref)]
#![allow(clippy::missing_errors_doc)]

//! This module adds serde serialization and deserialization support for fee rates.
//!
//! Since there is not a default way to serialize and deserialize fee rates, multiple
//! ways are supported and it's up to the user to decide which serialization to use.
//!
//! The provided modules can be used as follows:
//!
//! ```
//! use serde::{Serialize, Deserialize};
//! use bitcoin_units::{fee_rate, FeeRate};
//!
//! #[derive(Serialize, Deserialize)]
//! pub struct Foo {
//!     #[serde(with = "fee_rate::serde::as_sat_per_kwu_floor")]
//!     pub fee_rate: FeeRate,
//! }
//! ```

pub mod as_sat_per_kwu_floor {
    //! Serializes and deserializes [`FeeRate`] denominated in satoshis per 1000 weight units.
    //!
    //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_kwu_floor")]`.

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::FeeRate;

    #[inline]
    pub fn serialize<S: Serializer>(f: &FeeRate, s: S) -> Result<S::Ok, S::Error> {
        u64::serialize(&f.to_sat_per_kwu_floor(), s)
    }

    #[inline]
    pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<FeeRate, D::Error> {
        use crate::serde::de::Error;

        let sat_per_kwu = u64::deserialize(d)?;
        FeeRate::from_sat_per_kwu(sat_per_kwu).into_result().map_err(|_| {
            let unexpected = serde::de::Unexpected::Unsigned(sat_per_kwu);
            let expected = &"a non-negative integer up to 4611686018427387";
            D::Error::invalid_value(unexpected, expected)
        })
    }

    pub mod opt {
        //! Serializes and deserializes [`Option<FeeRate>`] denominated in satoshis per 1000 weight units.
        //!
        //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_kwu_floor::opt")]`.

        use core::fmt;

        use serde::{de, Deserializer, Serialize, Serializer};

        use crate::FeeRate;

        #[inline]
        #[allow(clippy::ref_option)] // API forced by serde.
        pub fn serialize<S: Serializer>(f: &Option<FeeRate>, s: S) -> Result<S::Ok, S::Error> {
            f.map(FeeRate::to_sat_per_kwu_floor).serialize(s)
        }

        pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Option<FeeRate>, D::Error> {
            struct VisitOpt;

            impl<'de> de::Visitor<'de> for VisitOpt {
                type Value = Option<FeeRate>;

                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    write!(f, "an Option<u64>")
                }

                #[inline]
                fn visit_none<E>(self) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    Ok(None)
                }

                #[inline]
                fn visit_unit<E>(self) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    Ok(None)
                }

                #[inline]
                fn visit_some<D>(self, d: D) -> Result<Self::Value, D::Error>
                where
                    D: Deserializer<'de>,
                {
                    Ok(Some(super::deserialize(d)?))
                }
            }
            d.deserialize_option(VisitOpt)
        }
    }

    #[cfg(feature = "alloc")]
    pub mod vec {
        //! Serializes and deserializes [`Vec<FeeRate>`] denominated in satoshis per 1000 weight units.
        //!
        //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_kwu_floor::vec")]`.

        use alloc::vec::Vec;
        use core::fmt;

        use serde::de::{self, SeqAccess};
        use serde::{Deserialize, Deserializer, Serializer};

        use crate::FeeRate;

        #[inline]
        pub fn serialize<S: Serializer>(f: &[FeeRate], s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(f.iter().map(|rate| rate.to_sat_per_kwu_floor()))
        }

        // Errors on overflow.
        pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Vec<FeeRate>, D::Error> {
            struct VisitVec;

            impl<'de> de::Visitor<'de> for VisitVec {
                type Value = Vec<FeeRate>;

                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    write!(f, "a sequence of u64")
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: SeqAccess<'de>,
                {
                    struct Wrapper(FeeRate);

                    impl<'de> Deserialize<'de> for Wrapper {
                        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                            super::deserialize(d).map(Wrapper)
                        }
                    }

                    let mut out = Vec::with_capacity(
                        internals::serde::cautious_size_hint::<FeeRate>(seq.size_hint()),
                    );
                    while let Some(wrapped) = seq.next_element::<Wrapper>()? {
                        out.push(wrapped.0);
                    }
                    Ok(out)
                }
            }

            d.deserialize_seq(VisitVec)
        }
    }
}

pub mod as_sat_per_vb_floor {
    //! Serializes and deserializes [`FeeRate`] denominated in satoshis per virtual byte.
    //!
    //! When serializing use floor division to convert per kwu to per virtual byte.
    //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_vb_floor")]`.

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::{Amount, FeeRate};

    #[inline]
    pub fn serialize<S: Serializer>(f: &FeeRate, s: S) -> Result<S::Ok, S::Error> {
        u64::serialize(&f.to_sat_per_vb_floor(), s)
    }

    // Errors on overflow.
    #[inline]
    pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<FeeRate, D::Error> {
        let sat = u64::deserialize(d)?;
        FeeRate::from_per_vb(Amount::from_sat(sat).map_err(|_| {
            serde::de::Error::invalid_value(
                serde::de::Unexpected::Unsigned(sat),
                &"a non-negative integer number of satoshis up to 2 100 000 000 000 000",
            )
        })?)
        .into_result()
        .map_err(|_| {
            serde::de::Error::invalid_value(
                serde::de::Unexpected::Unsigned(sat),
                &"a non-negative integer number of satoshis up to 2 100 000 000 000 000",
            )
        })
    }

    pub mod opt {
        //! Serializes and deserializes [`Option<FeeRate>`] denominated in satoshis per virtual byte.
        //!
        //! When serializing use floor division to convert per kwu to per virtual byte.
        //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_vb_floor::opt")]`.

        use core::fmt;

        use serde::{de, Deserializer, Serialize, Serializer};

        use crate::fee_rate::FeeRate;

        #[inline]
        #[allow(clippy::ref_option)] // API forced by serde.
        pub fn serialize<S: Serializer>(f: &Option<FeeRate>, s: S) -> Result<S::Ok, S::Error> {
            f.map(FeeRate::to_sat_per_vb_floor).serialize(s)
        }

        pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Option<FeeRate>, D::Error> {
            struct VisitOpt;

            impl<'de> de::Visitor<'de> for VisitOpt {
                type Value = Option<FeeRate>;

                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    write!(f, "an Option<u64>")
                }

                #[inline]
                fn visit_none<E>(self) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    Ok(None)
                }

                #[inline]
                fn visit_unit<E>(self) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    Ok(None)
                }

                #[inline]
                fn visit_some<D>(self, d: D) -> Result<Self::Value, D::Error>
                where
                    D: Deserializer<'de>,
                {
                    Ok(Some(super::deserialize(d)?))
                }
            }
            d.deserialize_option(VisitOpt)
        }
    }

    #[cfg(feature = "alloc")]
    pub mod vec {
        //! Serializes and deserializes [`Vec<FeeRate>`] denominated in satoshis per virtual byte.
        //!
        //! When serializing use floor division to convert per kwu to per virtual byte.
        //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_vb_floor::vec")]`.

        use alloc::vec::Vec;
        use core::fmt;

        use serde::de::{self, SeqAccess};
        use serde::{Deserialize, Deserializer, Serializer};

        use crate::FeeRate;

        #[inline]
        pub fn serialize<S: Serializer>(f: &[FeeRate], s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(f.iter().map(|rate| rate.to_sat_per_vb_floor()))
        }

        // Errors on overflow.
        pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Vec<FeeRate>, D::Error> {
            struct VisitVec;

            impl<'de> de::Visitor<'de> for VisitVec {
                type Value = Vec<FeeRate>;

                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    write!(f, "a sequence of u64")
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: SeqAccess<'de>,
                {
                    struct Wrapper(FeeRate);

                    impl<'de> Deserialize<'de> for Wrapper {
                        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                            super::deserialize(d).map(Wrapper)
                        }
                    }

                    let mut out = Vec::with_capacity(
                        internals::serde::cautious_size_hint::<FeeRate>(seq.size_hint()),
                    );
                    while let Some(wrapped) = seq.next_element::<Wrapper>()? {
                        out.push(wrapped.0);
                    }
                    Ok(out)
                }
            }

            d.deserialize_seq(VisitVec)
        }
    }
}

pub mod as_sat_per_vb_ceil {
    //! Serializes and deserializes [`FeeRate`] denominated in satoshis per virtual byte.
    //!
    //! When serializing use ceil division to convert per kwu to per virtual byte.
    //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_vb_ceil")]`.

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::{Amount, FeeRate};

    #[inline]
    pub fn serialize<S: Serializer>(f: &FeeRate, s: S) -> Result<S::Ok, S::Error> {
        u64::serialize(&f.to_sat_per_vb_ceil(), s)
    }

    // Errors on overflow.
    #[inline]
    pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<FeeRate, D::Error> {
        let sat = u64::deserialize(d)?;
        FeeRate::from_per_vb(Amount::from_sat(sat).map_err(|_| {
            serde::de::Error::invalid_value(
                serde::de::Unexpected::Unsigned(sat),
                &"a non-negative integer sat value less than 21M BTC",
            )
        })?)
        .into_result()
        .map_err(|_| {
            serde::de::Error::invalid_value(
                serde::de::Unexpected::Unsigned(sat),
                &"a non-negative integer up to 18446744073709",
            )
        })
    }

    pub mod opt {
        //! Serializes and deserializes [`Option<FeeRate>`] denominated in satoshis per virtual byte.
        //!
        //! When serializing use ceil division to convert per kwu to per virtual byte.
        //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_vb_ceil::opt")]`.

        use core::fmt;

        use serde::{de, Deserializer, Serialize, Serializer};

        use crate::fee_rate::FeeRate;

        #[inline]
        #[allow(clippy::ref_option)] // API forced by serde.
        pub fn serialize<S: Serializer>(f: &Option<FeeRate>, s: S) -> Result<S::Ok, S::Error> {
            f.map(FeeRate::to_sat_per_vb_ceil).serialize(s)
        }

        pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Option<FeeRate>, D::Error> {
            struct VisitOpt;

            impl<'de> de::Visitor<'de> for VisitOpt {
                type Value = Option<FeeRate>;

                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    write!(f, "an Option<u64>")
                }

                #[inline]
                fn visit_none<E>(self) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    Ok(None)
                }

                #[inline]
                fn visit_unit<E>(self) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    Ok(None)
                }

                #[inline]
                fn visit_some<D>(self, d: D) -> Result<Self::Value, D::Error>
                where
                    D: Deserializer<'de>,
                {
                    Ok(Some(super::deserialize(d)?))
                }
            }
            d.deserialize_option(VisitOpt)
        }
    }

    #[cfg(feature = "alloc")]
    pub mod vec {
        //! Serializes and deserializes [`Vec<FeeRate>`] denominated in satoshis per virtual byte.
        //!
        //! When serializing use ceil division to convert per kwu to per virtual byte.
        //! Use with `#[serde(with = "fee_rate::serde::as_sat_per_vb_ceil::vec")]`.

        use alloc::vec::Vec;
        use core::fmt;

        use serde::de::{self, SeqAccess};
        use serde::{Deserialize, Deserializer, Serializer};

        use crate::FeeRate;

        #[inline]
        pub fn serialize<S: Serializer>(f: &[FeeRate], s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(f.iter().map(|rate| rate.to_sat_per_vb_ceil()))
        }

        // Errors on overflow.
        pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Vec<FeeRate>, D::Error> {
            struct VisitVec;

            impl<'de> de::Visitor<'de> for VisitVec {
                type Value = Vec<FeeRate>;

                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    write!(f, "a sequence of u64")
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: SeqAccess<'de>,
                {
                    struct Wrapper(FeeRate);

                    impl<'de> Deserialize<'de> for Wrapper {
                        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                            super::deserialize(d).map(Wrapper)
                        }
                    }

                    let mut out = Vec::with_capacity(
                        internals::serde::cautious_size_hint::<FeeRate>(seq.size_hint()),
                    );
                    while let Some(wrapped) = seq.next_element::<Wrapper>()? {
                        out.push(wrapped.0);
                    }
                    Ok(out)
                }
            }

            d.deserialize_seq(VisitVec)
        }
    }
}
