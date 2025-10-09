//! Range-constrained comparison utilities for cryptographically safe comparisons.
//!
//! This module provides utilities for safely comparing field elements by ensuring
//! they are constrained to known ranges before comparison.
//!
//! # Why Range Constraints Matter
//!
//! Field elements in a finite field mod p form a cyclic group with no natural ordering.
//! Direct comparison of field elements as unsigned integers is mathematically incorrect
//! unless both values are proven to be in the same bounded range.
//!
//! # Example: The Problem
//!
//! ```ignore
//! // In a field with modulus p = 17:
//! let a = F::from(16);  // This is ≡ -1 (mod 17)
//! let b = F::from(1);
//!
//! // Comparing as unsigned integers: 16 > 1 ✓
//! // But mathematically in Z: -1 < 1
//! // This can lead to invalid proofs!
//! ```
//!
//! # Solution: Range-Constrained Comparisons
//!
//! To safely compare values:
//! 1. Constrain both values to a known range [0, 2^N) using lookup tables or decomposition
//! 2. Ensure N is small enough that 2^N < p (the field modulus)
//! 3. Only then perform the comparison
//!
//! # Usage Example
//!
//! ```ignore
//! use halo2_proofs::plonk::range_check::RangeConstrained;
//!
//! // In your circuit configuration:
//! let range_table = meta.lookup_table_column();
//! // ... populate range_table with [0, 2^16) ...
//!
//! // In your gate:
//! meta.create_gate("safe_comparison", |meta| {
//!     let a = meta.query_advice(a_col, Rotation::cur());
//!     let b = meta.query_advice(b_col, Rotation::cur());
//!
//!     // This is UNSAFE without range checks!
//!     // vec![a.less_than(b)]
//! });
//!
//! // Add range constraints via lookup:
//! meta.lookup(|meta| {
//!     let a = meta.query_advice(a_col, Rotation::cur());
//!     vec![(a, range_table)]  // Proves a ∈ [0, 2^16)
//! });
//! meta.lookup(|meta| {
//!     let b = meta.query_advice(b_col, Rotation::cur());
//!     vec![(b, range_table)]  // Proves b ∈ [0, 2^16)
//! });
//! ```

use ff::PrimeField;

/// Helper struct to document that a value has been range-constrained.
///
/// This is a marker type used in documentation and examples to show
/// the proper pattern for range-constrained comparisons.
///
/// # Note
///
/// This is a documentation aid, not enforced at the type level.
/// You must still manually add the range constraints in your circuit.
#[derive(Debug, Clone, Copy)]
pub struct RangeConstrained<F> {
    /// The maximum bit width this value is constrained to
    pub bit_width: usize,
    /// Marker for the field type
    _marker: std::marker::PhantomData<F>,
}

impl<F: PrimeField> RangeConstrained<F> {
    /// Documents that a value is constrained to the range [0, 2^bit_width).
    ///
    /// # Safety
    ///
    /// This does NOT add constraints! It's purely documentation.
    /// You must add the actual range constraints in your circuit.
    pub fn new(bit_width: usize) -> Self {
        assert!(
            bit_width < F::NUM_BITS as usize,
            "Range must be smaller than field modulus"
        );
        RangeConstrained {
            bit_width,
            _marker: std::marker::PhantomData,
        }
    }

    /// Returns the maximum value (2^bit_width - 1) that can be represented.
    ///
    /// # Panics
    ///
    /// Panics if bit_width >= F::NUM_BITS, which should never happen if
    /// constructed via `new()`.
    pub fn max_value(&self) -> F {
        // Defensive check: this should never fail if constructed via new()
        assert!(
            self.bit_width < F::NUM_BITS as usize,
            "bit_width {} must be less than field bits {} to avoid modular wrap-around",
            self.bit_width,
            F::NUM_BITS
        );

        // Calculate 2^bit_width - 1
        // We use doubling which is efficient and works for all field types
        let mut power_of_two = F::ONE;
        for _ in 0..self.bit_width {
            power_of_two = power_of_two.double();
        }
        power_of_two - F::ONE
    }
}

/// Common range sizes for lookups.
pub mod ranges {
    /// 8-bit range: [0, 256)
    pub const BITS_8: usize = 8;

    /// 16-bit range: [0, 65536)
    pub const BITS_16: usize = 16;

    /// 32-bit range: [0, 2^32)
    pub const BITS_32: usize = 32;

    /// 64-bit range: [0, 2^64)
    pub const BITS_64: usize = 64;

    /// 128-bit range: [0, 2^128)
    pub const BITS_128: usize = 128;
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasta_curves::pallas::Base;

    #[test]
    fn test_range_constrained_creation() {
        let rc = RangeConstrained::<Base>::new(64);
        assert_eq!(rc.bit_width, 64);
    }

    #[test]
    #[should_panic(expected = "Range must be smaller than field modulus")]
    fn test_range_too_large() {
        // Pallas base field is ~255 bits
        let _rc = RangeConstrained::<Base>::new(256);
    }

    #[test]
    fn test_max_value() {
        let rc8 = RangeConstrained::<Base>::new(8);
        assert_eq!(rc8.max_value(), Base::from(255));

        let rc16 = RangeConstrained::<Base>::new(16);
        assert_eq!(rc16.max_value(), Base::from(65535));
    }
}
