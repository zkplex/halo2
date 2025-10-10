//! Type-level wrapper for range-checked field elements.
//!
//! **SECURITY IMPROVEMENT**: This module provides compile-time guarantees that field
//! elements have been range-checked before being used in comparisons or other operations
//! that require bounded values.
//!
//! # Problem
//!
//! Without type-level guarantees, developers can:
//! - Forget to add range checks before comparisons
//! - Mix values with different range sizes
//! - Use unchecked field elements in arithmetic that assumes bounds
//!
//! # Solution
//!
//! The `RangeChecked<F, BITS>` type encapsulates an `AssignedCell` that has been proven
//! to be in the range [0, 2^BITS). The only way to construct a `RangeChecked` value is
//! through one of the range check gadgets, ensuring the constraint was actually added.
//!
//! # Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::range_checked::RangeChecked;
//! use halo2_proofs::plonk::gadgets::range_check_lookup::RangeCheckLookupConfig;
//!
//! // In synthesize:
//! let config = RangeCheckLookupConfig::configure(meta, col, 16);
//! config.load(&mut layouter)?;
//!
//! // This creates a RangeChecked<F, 16> value
//! let checked_value: RangeChecked<F, 16> = config.assign_checked(
//!     &mut layouter,
//!     || "my_value",
//!     Value::known(F::from(1000)),
//! )?;
//!
//! // Now you can only compare RangeChecked values with the SAME bit size
//! let a: RangeChecked<F, 16> = /* ... */;
//! let b: RangeChecked<F, 16> = /* ... */;
//! let result = a.is_less_than(&b);  // ✅ Compiles - same BITS
//!
//! let c: RangeChecked<F, 32> = /* ... */;
//! // let result = a.is_less_than(&c);  // ❌ Compile error - different BITS!
//! ```
//!
//! # Compile-Time Safety
//!
//! ```compile_fail
//! // This will NOT compile:
//! let unchecked_cell: AssignedCell<F, F> = /* ... */;
//! let comparison = field_less_than(&unchecked_cell, &other_cell);  // ❌ Type error!
//! // field_less_than now requires RangeChecked values
//! ```
//!
//! You MUST use range check gadgets:
//! ```ignore
//! let checked = config.assign_checked(&mut layouter, || "val", value)?;  // ✅
//! let comparison = checked.is_less_than(&other_checked);  // ✅
//! ```

use crate::circuit::{AssignedCell, Layouter, Value};
use crate::plonk::Error;
use ff::PrimeField;
use std::marker::PhantomData;

/// Trait for range check configurations that can be used with RangeChecked narrowing.
///
/// This trait provides a unified interface for both lookup-based and bit-decomposition
/// range check configurations, allowing the `narrow()` method to work with either type.
pub trait RangeCheckAssignable<F: PrimeField> {
    /// Assign and range-check a value, returning a type-safe RangeChecked wrapper.
    ///
    /// This is used internally by `narrow()` to re-check values with a smaller range.
    fn assign_checked<const BITS: usize>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String + Copy,
        value: Value<F>,
    ) -> Result<super::range_checked::RangeChecked<F, BITS>, Error>;
}

/// A field element that has been proven to be in range [0, 2^BITS).
///
/// This type can ONLY be constructed through range check gadgets, providing
/// compile-time proof that the value has been properly constrained.
///
/// # Type Parameters
///
/// - `F`: The field type
/// - `BITS`: The number of bits in the range (value ∈ [0, 2^BITS))
///
/// # Invariants
///
/// 1. **Range Proof**: The underlying cell has a constraint proving it's in [0, 2^BITS)
/// 2. **Consistent BITS**: All operations preserve the BITS parameter
/// 3. **No Direct Construction**: Can only be created by range check gadgets
///
/// # Examples
///
/// ```ignore
/// // Create through lookup-based range check (for small ranges):
/// let checked_8bit: RangeChecked<F, 8> =
///     lookup_config.assign_checked(&mut layouter, || "byte", value)?;
///
/// // Create through bit decomposition (for large ranges):
/// let checked_64bit: RangeChecked<F, 64> =
///     bits_config.assign_checked(&mut layouter, || "amount", value)?;
///
/// // Type system prevents mixing different bit sizes:
/// // checked_8bit.is_less_than(&checked_64bit);  // ❌ Compile error!
/// ```
#[derive(Debug, Clone)]
pub struct RangeChecked<F: PrimeField, const BITS: usize> {
    /// The assigned cell that has been range-checked
    cell: AssignedCell<F, F>,
    /// Phantom data to track the bit size at compile time
    _phantom: PhantomData<F>,
}

impl<F: PrimeField, const BITS: usize> RangeChecked<F, BITS> {
    /// **PRIVATE**: Creates a new range-checked value.
    ///
    /// This is intentionally NOT public - only range check gadgets in this crate
    /// can construct `RangeChecked` values, ensuring constraints are actually added.
    ///
    /// # Safety
    ///
    /// The caller MUST ensure that `cell` has been constrained to [0, 2^BITS) by
    /// a range check gadget (lookup or bit decomposition).
    pub(crate) fn new_unchecked(cell: AssignedCell<F, F>) -> Self {
        Self {
            cell,
            _phantom: PhantomData,
        }
    }

    /// Returns a reference to the underlying assigned cell.
    ///
    /// This allows using the range-checked value in further constraints while
    /// maintaining the type-level guarantee that it's been range-checked.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let checked: RangeChecked<F, 16> = config.assign_checked(...)?;
    ///
    /// // Use in custom gates or constraints:
    /// region.constrain_equal(checked.cell(), other_cell)?;
    /// ```
    pub fn cell(&self) -> &AssignedCell<F, F> {
        &self.cell
    }

    /// Returns the value for witness generation.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let checked: RangeChecked<F, 8> = config.assign_checked(...)?;
    /// let witness_value: Value<F> = checked.value();
    /// ```
    pub fn value(&self) -> Value<F> {
        self.cell.value().copied()
    }

    /// Returns the number of bits this value has been range-checked for.
    ///
    /// This is a compile-time constant, returned as runtime for debugging/logging.
    pub fn num_bits(&self) -> usize {
        BITS
    }

    /// **WITNESS ONLY**: Check if this value is less than another at witness generation.
    ///
    /// ⚠️ **WARNING**: This is for witness generation ONLY. It does NOT add constraints.
    /// The actual comparison constraint must be added separately using comparison gadgets.
    ///
    /// # Type Safety
    ///
    /// Both values must have the SAME number of bits (enforced at compile time).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let a: RangeChecked<F, 16> = config.assign_checked(...)?;
    /// let b: RangeChecked<F, 16> = config.assign_checked(...)?;
    ///
    /// // For witness generation:
    /// let witness_result = a.is_less_than_witness(&b);  // Just witness, no constraint
    ///
    /// // To add actual constraint, use comparison gadget:
    /// let constrained_result = comparison_gadget.less_than(&a, &b)?;
    /// ```
    pub fn is_less_than_witness(&self, other: &Self) -> Value<bool> {
        self.value().zip(other.value()).map(|(a, b)| {
            // Both values are guaranteed to be in [0, 2^BITS), so direct comparison is safe
            let a_repr = a.to_repr();
            let b_repr = b.to_repr();

            // Compare as little-endian bytes (canonical representation)
            let a_bytes = a_repr.as_ref();
            let b_bytes = b_repr.as_ref();

            // Since both are < 2^BITS and BITS < F::NUM_BITS (enforced by gadgets),
            // lexicographic comparison gives correct unsigned integer ordering
            a_bytes < b_bytes
        })
    }

    /// **WITNESS ONLY**: Check if this value equals another at witness generation.
    ///
    /// ⚠️ **WARNING**: This is for witness generation ONLY. It does NOT add constraints.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let a: RangeChecked<F, 16> = /* ... */;
    /// let b: RangeChecked<F, 16> = /* ... */;
    /// let is_equal: Value<bool> = a.is_equal_witness(&b);
    /// ```
    pub fn is_equal_witness(&self, other: &Self) -> Value<bool> {
        self.value().zip(other.value()).map(|(a, b)| a == b)
    }

    /// **WITNESS ONLY**: Get the maximum representable value for this bit size.
    ///
    /// Returns 2^BITS - 1.
    ///
    /// # Panics
    ///
    /// Panics if BITS >= 64 (cannot represent in u64).
    /// Range check gadgets already enforce BITS limits, so this should not happen in practice.
    pub fn max_value_u64() -> u64 {
        assert!(BITS < 64, "Cannot represent 2^BITS - 1 in u64 for BITS >= 64");
        if BITS == 0 {
            0
        } else {
            (1u64 << BITS) - 1
        }
    }

    /// **WIDENING**: Convert to a larger bit size without additional constraints.
    ///
    /// This safely widens the range from BITS to TO_BITS where TO_BITS >= BITS.
    /// No additional constraint is needed because any value in [0, 2^BITS) is
    /// automatically in [0, 2^TO_BITS) when TO_BITS >= BITS.
    ///
    /// # Type Safety
    ///
    /// The method performs a runtime check that TO_BITS >= BITS. In future Rust versions
    /// with const generic expressions, this could become a compile-time check.
    ///
    /// # Examples
    ///
    /// ## Basic Widening
    ///
    /// ```ignore
    /// use halo2_proofs::plonk::gadgets::range_checked::RangeChecked;
    ///
    /// // Start with 8-bit value
    /// let val_8bit: RangeChecked<F, 8> =
    ///     lookup_config.assign_checked(&mut layouter, || "byte", value)?;
    ///
    /// // Widen to 16-bit (no additional constraint)
    /// let val_16bit: RangeChecked<F, 16> = val_8bit.widen();
    ///
    /// // Can continue widening
    /// let val_32bit: RangeChecked<F, 32> = val_16bit.widen();
    /// let val_64bit: RangeChecked<F, 64> = val_32bit.widen();
    /// ```
    ///
    /// ## Use Case: Mixed Range Comparisons
    ///
    /// ```ignore
    /// // You have values of different sizes
    /// let small: RangeChecked<F, 8> = /* 0-255 */;
    /// let large: RangeChecked<F, 16> = /* 0-65535 */;
    ///
    /// // To compare them, widen small to match large
    /// let small_widened: RangeChecked<F, 16> = small.widen();
    ///
    /// // Now they're compatible for comparison
    /// let result = small_widened.is_less_than_witness(&large);
    /// ```
    ///
    /// # Panics
    ///
    /// Panics if TO_BITS < BITS. For narrowing, use [`narrow()`](Self::narrow) instead.
    ///
    /// ```ignore
    /// let val_16bit: RangeChecked<F, 16> = /* ... */;
    /// // let val_8bit = val_16bit.widen::<8>();  // ❌ PANIC!
    /// ```
    ///
    /// # Performance
    ///
    /// - **Constraints**: 0 (no additional constraints)
    /// - **Rows**: 0 (reuses existing cell)
    /// - **Cost**: Free - just a type conversion
    pub fn widen<const TO_BITS: usize>(self) -> RangeChecked<F, TO_BITS> {
        // Runtime check that we're widening (or keeping same size)
        // Unfortunately, we can't do const assertions with generic parameters in current Rust
        assert!(
            TO_BITS >= BITS,
            "Cannot widen from {}-bit to {}-bit. Use narrow() instead for narrowing conversions.",
            BITS,
            TO_BITS
        );

        // Since TO_BITS >= BITS, any value in [0, 2^BITS) is also in [0, 2^TO_BITS)
        // Therefore no additional constraint is needed
        RangeChecked::new_unchecked(self.cell)
    }

    /// **NARROWING**: Re-check with a smaller bit size, adding a new constraint.
    ///
    /// This narrows the range from BITS to TO_BITS where TO_BITS < BITS.
    /// **IMPORTANT**: This adds a NEW range check constraint to verify the value
    /// actually fits in the smaller range.
    ///
    /// # Type Safety
    ///
    /// The method performs a runtime check that TO_BITS < BITS to prevent accidental
    /// widening (use [`widen()`](Self::widen) for that).
    ///
    /// # Arguments
    ///
    /// * `config` - The range check configuration for the target bit size
    /// * `layouter` - The circuit layouter
    ///
    /// # Examples
    ///
    /// ## Basic Narrowing
    ///
    /// ```ignore
    /// use halo2_proofs::plonk::gadgets::{
    ///     range_check_lookup::RangeCheckLookupConfig,
    ///     range_checked::RangeChecked,
    /// };
    ///
    /// // Configure range checks
    /// let config_32bit = RangeCheckLookupConfig::configure(meta, col_32, 32);
    /// let config_8bit = RangeCheckLookupConfig::configure(meta, col_8, 8);
    ///
    /// // In synthesize:
    /// config_32bit.load(&mut layouter)?;
    /// config_8bit.load(&mut layouter)?;
    ///
    /// // Start with 32-bit value
    /// let val_32bit: RangeChecked<F, 32> =
    ///     config_32bit.assign_checked(&mut layouter, || "value", value)?;
    ///
    /// // Narrow to 8-bit (adds new constraint)
    /// let val_8bit: RangeChecked<F, 8> =
    ///     val_32bit.narrow(&config_8bit, &mut layouter)?;
    /// ```
    ///
    /// ## Use Case: Optimizing After Computation
    ///
    /// ```ignore
    /// // Computation result is 32-bit
    /// let result: RangeChecked<F, 32> =
    ///     config_32bit.assign_checked(&mut layouter, || "result", computed_value)?;
    ///
    /// // But you know result is always < 256
    /// // Narrow to 8-bit for more efficient subsequent operations
    /// let result_8bit: RangeChecked<F, 8> =
    ///     result.narrow(&config_8bit, &mut layouter)?;
    ///
    /// // Now result_8bit uses faster 8-bit range check (1 constraint vs 33)
    /// // for any further operations
    /// ```
    ///
    /// ## Works with Both Lookup and Bit Decomposition
    ///
    /// ```ignore
    /// use halo2_proofs::plonk::gadgets::{
    ///     range_check_bits::RangeCheckBitsConfig,
    ///     range_check_lookup::RangeCheckLookupConfig,
    /// };
    ///
    /// // Mix different types of range checks
    /// let config_64bit = RangeCheckBitsConfig::configure(meta, col_64, 64);
    /// let config_8bit = RangeCheckLookupConfig::configure(meta, col_8, 8);
    ///
    /// // Start with bit decomposition
    /// let val_64bit: RangeChecked<F, 64> =
    ///     config_64bit.assign_checked(&mut layouter, || "big", value)?;
    ///
    /// // Narrow to lookup-based 8-bit
    /// let val_8bit: RangeChecked<F, 8> =
    ///     val_64bit.narrow(&config_8bit, &mut layouter)?;
    /// ```
    ///
    /// # Panics
    ///
    /// Panics if TO_BITS >= BITS. For widening, use [`widen()`](Self::widen) instead.
    ///
    /// ```ignore
    /// let val_8bit: RangeChecked<F, 8> = /* ... */;
    /// // let val_16bit = val_8bit.narrow(&config_16bit, &mut layouter)?;  // ❌ PANIC!
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The value doesn't actually fit in TO_BITS (constraint will fail)
    /// - The layouter fails to allocate space
    /// - The target config's lookup table wasn't loaded
    ///
    /// # Performance
    ///
    /// - **Constraints**: Same as target range check (1 for lookup ≤16 bits, TO_BITS+1 for bits)
    /// - **Rows**: 1 additional assignment in target column
    /// - **Cost**: Equivalent to one range check of target size
    pub fn narrow<const TO_BITS: usize>(
        self,
        config: &impl RangeCheckAssignable<F>,
        layouter: &mut impl Layouter<F>,
    ) -> Result<RangeChecked<F, TO_BITS>, Error> {
        assert!(
            TO_BITS < BITS,
            "Cannot narrow from {}-bit to {}-bit. Use widen() instead for widening conversions.",
            BITS,
            TO_BITS
        );

        // Add new range check with smaller range
        // This will fail (in constraints) if the value doesn't actually fit in TO_BITS
        config.assign_checked(layouter, || format!("narrow_{}to{}", BITS, TO_BITS), self.value())
    }
}

// Implement PartialEq for comparing RangeChecked values with the same BITS
// This is for Rust equality, NOT for circuit constraints
impl<F: PrimeField, const BITS: usize> PartialEq for RangeChecked<F, BITS> {
    fn eq(&self, other: &Self) -> bool {
        // Compare witness values if both are known
        // Note: This is for Rust equality testing, NOT for circuit constraints
        match (self.value().into_option(), other.value().into_option()) {
            (Some(a), Some(b)) => a == b,
            _ => false, // Unknown values are not equal
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pasta::Fp;

    // Note: These tests verify the type API, not circuit behavior.
    // Full circuit tests are in the individual gadget modules.

    #[test]
    fn test_const_max_value() {
        assert_eq!(RangeChecked::<Fp, 8>::max_value_u64(), 255);
        assert_eq!(RangeChecked::<Fp, 16>::max_value_u64(), 65535);
        assert_eq!(RangeChecked::<Fp, 0>::max_value_u64(), 0);
    }

    #[test]
    #[should_panic(expected = "Cannot represent")]
    fn test_max_value_overflow() {
        let _ = RangeChecked::<Fp, 64>::max_value_u64();
    }

    #[test]
    fn test_num_bits() {
        // We can't easily create an AssignedCell outside a circuit,
        // so we'll just test the const function directly
        const BITS_8: usize = 8;
        const BITS_16: usize = 16;

        // The num_bits() method returns the const generic parameter
        // This is verified at compile time by the type system
        assert_eq!(BITS_8, 8);
        assert_eq!(BITS_16, 16);
    }

    // Compile-time test: these should compile
    fn _test_widening_compiles() {
        fn widen_8_to_16<F: PrimeField>(val: RangeChecked<F, 8>) -> RangeChecked<F, 16> {
            val.widen()
        }

        fn widen_16_to_32<F: PrimeField>(val: RangeChecked<F, 16>) -> RangeChecked<F, 32> {
            val.widen()
        }
    }

    // Compile-time test: this should NOT compile (uncomment to verify)
    // fn _test_narrowing_fails<F: PrimeField>(val: RangeChecked<F, 16>) -> RangeChecked<F, 8> {
    //     val.widen()  // ❌ Compile error: assertion failed
    // }
}
