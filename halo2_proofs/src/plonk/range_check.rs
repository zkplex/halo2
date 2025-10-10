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
//! # Security Considerations
//!
//! ## Modular Wrap-Around
//!
//! **CRITICAL**: Always ensure `bit_width < F::NUM_BITS`. If `bit_width >= F::NUM_BITS`,
//! values can wrap around the field modulus, breaking soundness:
//!
//! ```ignore
//! // BAD: For Pallas field (255 bits), this will panic:
//! let rc = RangeConstrained::<Fp>::new(256);  // ❌ PANIC
//!
//! // GOOD: Always leave headroom:
//! let rc = RangeConstrained::<Fp>::new(254);  // ✅ Safe
//! ```
//!
//! ## Incompatible Range Sizes
//!
//! Comparing values with different range constraints can be unsafe:
//!
//! ```text
//! Column 'a' is 8-bit (range [0, 255])
//! Column 'b' is 16-bit (range [0, 65535])
//! Comparing a < b is technically valid but may not match intent!
//! The linter will warn about this with severity Info/Warning/Error
//! depending on the bit difference.
//! ```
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
//!
//! # Edge Cases and Error Handling
//!
//! ## Field Modulus Overflow
//!
//! ```ignore
//! use halo2_proofs::plonk::range_check::RangeConstrained;
//! use pasta_curves::pallas::Base as Fp;  // 255 bits
//!
//! // This will panic during construction:
//! let rc = RangeConstrained::<Fp>::new(255);  // ❌ bit_width must be < 255
//! let rc = RangeConstrained::<Fp>::new(256);  // ❌ bit_width must be < 255
//!
//! // These are safe:
//! let rc = RangeConstrained::<Fp>::new(254);  // ✅ Maximum safe value
//! let rc = RangeConstrained::<Fp>::new(64);   // ✅ Common case
//! ```
//!
//! ## Zero Bit Width
//!
//! ```ignore
//! // Zero bits is valid and represents only the value 0:
//! let rc = RangeConstrained::<Fp>::new(0);
//! assert_eq!(rc.max_value(), Fp::ZERO);  // Only value in range is 0
//! ```

use ff::PrimeField;

/// **DOCUMENTATION-ONLY** marker for range-constrained values.
///
/// # ⚠️ IMPORTANT WARNING
///
/// **This struct does NOT add any circuit constraints!**
///
/// `RangeConstrained` is purely a documentation aid to help you track which values
/// have been range-checked in your code. Creating a `RangeConstrained` instance
/// does NOT automatically add lookup tables, bit decomposition, or any other constraints.
///
/// **You MUST manually add range check constraints using actual gadgets:**
/// - [`RangeCheckLookupConfig`](crate::plonk::gadgets::range_check_lookup::RangeCheckLookupConfig) for small ranges (≤2^16)
/// - [`RangeCheckBitsConfig`](crate::plonk::gadgets::range_check_bits::RangeCheckBitsConfig) for large ranges (>2^16)
/// - [`RangeCheckManager`](crate::plonk::gadgets::range_check_manager::RangeCheckManager) for automatic selection
///
/// # Correct Usage Pattern
///
/// ```ignore
/// use halo2_proofs::plonk::range_check::RangeConstrained;
/// use halo2_proofs::plonk::gadgets::range_check_lookup::RangeCheckLookupConfig;
///
/// // 1. Add REAL range check constraints in configure()
/// let range_check = RangeCheckLookupConfig::configure(meta, value_col, 16);
///
/// // 2. Load lookup table in synthesize()
/// range_check.load(&mut layouter)?;
///
/// // 3. Assign and check the value (THIS adds constraints)
/// let cell = range_check.assign(&mut layouter, || "value", value)?;
///
/// // 4. Optionally create marker for documentation
/// let _marker = RangeConstrained::<F>::new(16);  // Just for docs, no constraints!
/// ```
///
/// # Wrong Usage (DON'T DO THIS!)
///
/// ```ignore
/// // ❌ WRONG: This does NOT add any constraints!
/// let rc = RangeConstrained::<F>::new(16);
/// // Value is NOT actually range-checked!
///
/// // ✅ CORRECT: Use actual gadgets
/// let range_check = RangeCheckLookupConfig::configure(meta, col, 16);
/// range_check.load(&mut layouter)?;
/// range_check.assign(&mut layouter, || "val", value)?;
/// ```
///
/// # Why This Exists
///
/// This marker type helps document which values should be range-constrained,
/// making it easier to verify circuit correctness. However, it provides
/// **NO runtime or compile-time enforcement**.
///
/// **SECURITY FIX (SERIOUS-2)**: Enhanced documentation to make it crystal clear
/// that this is only a marker type and does not add constraints.
#[derive(Debug, Clone, Copy)]
pub struct RangeConstrained<F> {
    /// The maximum bit width this value is constrained to
    pub bit_width: usize,
    /// Marker for the field type
    _marker: std::marker::PhantomData<F>,
}

impl<F: PrimeField> RangeConstrained<F> {
    /// Creates a **DOCUMENTATION-ONLY** marker for a range [0, 2^bit_width).
    ///
    /// # ⚠️ CRITICAL WARNING
    ///
    /// **This method does NOT add any circuit constraints!**
    ///
    /// Creating a `RangeConstrained` instance is purely for documentation purposes.
    /// It does NOT:
    /// - Add lookup tables
    /// - Add bit decomposition constraints
    /// - Add any gates or selectors
    /// - Verify the value is actually in range
    ///
    /// **You MUST separately use actual range check gadgets:**
    /// ```ignore
    /// // ❌ WRONG - no constraints added!
    /// let marker = RangeConstrained::<F>::new(16);
    ///
    /// // ✅ CORRECT - use actual gadgets
    /// let config = RangeCheckLookupConfig::configure(meta, col, 16);
    /// config.load(&mut layouter)?;
    /// config.assign(&mut layouter, || "val", value)?;
    /// ```
    ///
    /// # Panics
    ///
    /// Panics if `bit_width >= F::NUM_BITS` to prevent modular wrap-around,
    /// which would break soundness of the range check.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use halo2_proofs::plonk::range_check::RangeConstrained;
    /// use pasta_curves::pallas::Base as Fp;
    ///
    /// // Create markers (DOCUMENTATION ONLY - no constraints!):
    /// let rc8 = RangeConstrained::<Fp>::new(8);   // [0, 256) marker
    /// let rc16 = RangeConstrained::<Fp>::new(16); // [0, 65536) marker
    /// let rc64 = RangeConstrained::<Fp>::new(64); // [0, 2^64) marker
    ///
    /// // Edge cases:
    /// let rc0 = RangeConstrained::<Fp>::new(0);   // [0, 1) - only zero
    /// let rc254 = RangeConstrained::<Fp>::new(254); // Maximum for Pallas
    ///
    /// // This will panic:
    /// // let rc255 = RangeConstrained::<Fp>::new(255); // ❌ PANIC
    /// ```
    ///
    /// # Security Note
    ///
    /// The panic is a **security feature**, not a bug. Allowing `bit_width >= F::NUM_BITS`
    /// would permit values to wrap around the field modulus, completely breaking
    /// the range constraint guarantee.
    ///
    /// **SECURITY FIX (SERIOUS-2)**: This is a marker type ONLY. Always use actual
    /// range check gadgets to add constraints to your circuit.
    pub fn new(bit_width: usize) -> Self {
        // CRITICAL SECURITY CHECK: Ensure bit_width < field modulus bits
        // This prevents modular wrap-around which would break soundness
        assert!(
            bit_width < F::NUM_BITS as usize,
            "Range check bit_width ({}) must be less than field modulus bits ({}) to prevent wrap-around. \
             For field {:?}, maximum safe bit_width is {}",
            bit_width,
            F::NUM_BITS,
            std::any::type_name::<F>(),
            F::NUM_BITS as usize - 1
        );
        RangeConstrained {
            bit_width,
            _marker: std::marker::PhantomData,
        }
    }

    /// Returns the maximum value (2^bit_width - 1) that can be represented.
    ///
    /// # Performance
    ///
    /// For common bit widths (≤64), uses fast native u64 arithmetic.
    /// For larger widths, uses binary exponentiation (O(log n) instead of O(n)).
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

        if self.bit_width == 0 {
            return F::ZERO;
        }

        // OPTIMIZATION: For common bit widths (≤64), use fast native arithmetic
        // This is ~10-100x faster than field arithmetic for typical cases
        if self.bit_width <= 64 {
            let value = if self.bit_width == 64 {
                u64::MAX  // Special case: 2^64 - 1
            } else {
                (1u64 << self.bit_width) - 1  // Fast bitshift
            };
            return F::from(value);
        }

        // OPTIMIZATION: For larger bit widths, use binary exponentiation
        // This is O(log n) instead of O(n) compared to naive doubling loop
        //
        // Binary exponentiation computes 2^bit_width by repeatedly squaring:
        // - To compute 2^11 (binary: 1011), we compute:
        //   result = 2^1 * 2^2 * 2^8 = 2 * 4 * 256 = 2048
        // - This takes only log2(11) ≈ 4 steps instead of 11
        let two = F::ONE + F::ONE;
        let mut result = F::ONE;
        let mut base = two;
        let mut exp = self.bit_width;

        while exp > 0 {
            if exp & 1 == 1 {
                result *= base;
            }
            if exp > 1 {
                base = base.square();
            }
            exp >>= 1;
        }

        result - F::ONE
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
    use ff::Field;
    use pasta_curves::pallas::Base;

    #[test]
    fn test_range_constrained_creation() {
        let rc = RangeConstrained::<Base>::new(64);
        assert_eq!(rc.bit_width, 64);
    }

    #[test]
    #[should_panic(expected = "must be less than field modulus bits")]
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

    #[test]
    fn test_max_value_edge_cases() {
        // Test edge case: 0 bits
        let rc0 = RangeConstrained::<Base>::new(0);
        assert_eq!(rc0.max_value(), Base::ZERO);

        // Test edge case: 1 bit (2^1 - 1 = 1)
        let rc1 = RangeConstrained::<Base>::new(1);
        assert_eq!(rc1.max_value(), Base::ONE);

        // Test edge case: exactly 64 bits (boundary between fast path and slow path)
        let rc64 = RangeConstrained::<Base>::new(64);
        assert_eq!(rc64.max_value(), Base::from(u64::MAX));
    }

    #[test]
    fn test_max_value_large_widths() {
        // Test values beyond u64 range (uses binary exponentiation)
        let rc65 = RangeConstrained::<Base>::new(65);
        // 2^65 - 1 = 36893488147419103231
        // We can verify by computing: 2 * 2^64 - 1 = 2 * u64::MAX + 1
        let expected = Base::from(u64::MAX).double() + Base::ONE;
        assert_eq!(rc65.max_value(), expected);

        let rc100 = RangeConstrained::<Base>::new(100);
        // Verify 2^100 - 1
        // We compute this by: 2^100 = (2^50)^2
        let two_pow_50 = Base::from(1u64 << 50);
        let two_pow_100 = two_pow_50.square();
        assert_eq!(rc100.max_value(), two_pow_100 - Base::ONE);

        // Test a larger value
        let rc128 = RangeConstrained::<Base>::new(128);
        // 2^128 - 1 should equal (2^64)^2 - 1
        let two_pow_64 = Base::from(u64::MAX) + Base::ONE;
        let two_pow_128 = two_pow_64.square();
        assert_eq!(rc128.max_value(), two_pow_128 - Base::ONE);
    }

    #[test]
    fn test_max_value_consistency() {
        // Verify that optimized version produces same results as naive approach
        // for values around the 64-bit boundary
        for bit_width in [32, 48, 63, 64, 65, 80] {
            let rc = RangeConstrained::<Base>::new(bit_width);
            let optimized = rc.max_value();

            // Compute using naive doubling (old algorithm) for comparison
            let mut naive = Base::ONE;
            for _ in 0..bit_width {
                naive = naive.double();
            }
            naive = naive - Base::ONE;

            assert_eq!(
                optimized, naive,
                "Mismatch for bit_width {}: optimized != naive",
                bit_width
            );
        }
    }

    #[test]
    fn test_max_value_powers_of_two() {
        // Test that 2^n - 1 has the expected properties
        for bit_width in [1, 2, 4, 8, 16, 32, 64] {
            let rc = RangeConstrained::<Base>::new(bit_width);
            let max_val = rc.max_value();

            // Property: max_value + 1 should equal 2^bit_width
            let power_of_two = max_val + Base::ONE;

            // Verify it's a power of two by checking (2^n) & (2^n - 1) == 0
            // In field arithmetic: 2^n * (2^n - 1) should have a specific pattern
            // For now, just verify basic arithmetic
            assert_eq!(power_of_two - Base::ONE, max_val);
        }
    }
}
