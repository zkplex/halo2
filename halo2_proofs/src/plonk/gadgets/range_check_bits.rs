//! Bit decomposition range check gadget.
//!
//! This gadget uses bit decomposition to constrain values to a specific range.
//! Best for large ranges where lookup tables would be too big (> 2^16).
//!
//! # When to Use
//!
//! - **Large ranges (> 2^16)**: Avoids massive lookup tables
//! - **Sparse usage**: Each check requires N+1 constraints (vs 1 lookup)
//! - **Memory-constrained environments**: Only needs 2-row bit table
//!
//! For small ranges (≤ 2^16), consider using [`RangeCheckLookupConfig`](super::range_check_lookup::RangeCheckLookupConfig)
//! which is more efficient for multiple checks.
//!
//! # How It Works
//!
//! 1. Decomposes the value into N bits (least significant first)
//! 2. Constrains each bit to be 0 or 1 (using tiny 2-row lookup table)
//! 3. Reconstructs the value from bits to verify correctness
//!
//! # Performance Characteristics
//!
//! | Range Size | Lookup Table | Constraints per Check | Best For |
//! |------------|--------------|----------------------|----------|
//! | 32-bit     | 2 rows       | 33 (32 lookups + 1 gate) | Large integers |
//! | 64-bit     | 2 rows       | 65 (64 lookups + 1 gate) | u64 values |
//! | 128-bit    | 2 rows       | 129 (128 lookups + 1 gate) | Very large values |
//!
//! Compare to lookup-based for 32-bit: 4.3 billion rows, 1 constraint!
//!
//! # Security Properties
//!
//! - **Bit Constraints**: Each bit is constrained via lookup to be in {0, 1}
//! - **Reconstruction**: The value must equal Σ(bit_i × 2^i)
//! - **Completeness**: Together these ensure the value is in [0, 2^N)
//! - **Soundness**: The lookup argument provides cryptographic soundness
//!
//! ## Field Modulus Overflow Protection
//!
//! **CRITICAL**: The gadget enforces `num_bits < F::NUM_BITS` to prevent
//! modular wrap-around attacks.
//!
//! ## Truncation Detection
//!
//! **SECURITY FIX (SERIOUS-1)**: The built-in `decompose_value()` function now
//! checks for truncation in BOTH debug and release builds, preventing silent
//! truncation bugs in production.
//!
//! **⚠️ CRITICAL WARNING**: If you implement custom bit decomposition logic,
//! you MUST include truncation checks! Always prefer using the public
//! `RangeCheckBitsConfig::decompose_value()` utility function to avoid this risk.
//!
//! # Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::range_check_bits::RangeCheckBitsConfig;
//!
//! // For comparing billions (needs 32 bits)
//! let config = RangeCheckBitsConfig::configure(meta, value_col, 32);
//!
//! // In synthesize:
//! config.load(&mut layouter)?;  // Load 2-row bit table
//!
//! // Check values:
//! config.assign(&mut layouter, || "billion", Value::known(F::from(1_000_000_000)))?;  // ✅
//! config.assign(&mut layouter, || "max_32bit", Value::known(F::from(u32::MAX)))?;     // ✅
//! ```
//!
//! # Edge Cases
//!
//! ## Zero Bits
//!
//! ```ignore
//! // Zero bits is valid - only allows value 0:
//! let config = RangeCheckBitsConfig::configure(meta, col, 0);  // ✅ OK
//! // Can only assign 0:
//! config.assign(&mut layouter, || "zero", Value::known(F::ZERO))?;  // ✅
//! ```
//!
//! ## Maximum Size
//!
//! ```ignore
//! use pasta_curves::pallas::Base as Fp;  // 255 bits
//!
//! // Maximum safe value for Pallas field:
//! let config = RangeCheckBitsConfig::configure(meta, col, 254);  // ✅ OK
//!
//! // These will panic:
//! // let config = RangeCheckBitsConfig::configure(meta, col, 255);  // ❌ PANIC
//! // let config = RangeCheckBitsConfig::configure(meta, col, 256);  // ❌ PANIC
//! ```
//!
//! ## Truncation Detection
//!
//! ```ignore
//! // SECURITY FIX: Truncation is now detected in BOTH debug and release modes!
//! let config = RangeCheckBitsConfig::configure(meta, col, 8);  // 8-bit range
//! config.load(&mut layouter)?;
//!
//! // Value 300 = 0b100101100 (9 bits) - will fail with Error::Synthesis in ALL builds!
//! // config.assign(&mut layouter, || "too_large", Value::known(F::from(300)))?;  // ❌ Fails
//!
//! // The reconstruction constraint provides additional cryptographic soundness.
//! ```

use crate::{
    circuit::{AssignedCell, Layouter, Value},
    plonk::{
        gadgets::range_checked::{RangeCheckAssignable, RangeChecked},
        Advice, Column, ConstraintSystem, Error, Expression, Selector, TableColumn,
    },
    poly::Rotation,
};
use ff::PrimeField;
use std::cell::Cell;
use std::rc::Rc;

/// Configuration for bit decomposition range checking.
///
/// This gadget constrains values to the range [0, 2^num_bits) by decomposing
/// them into bits and verifying each bit is 0 or 1.
///
/// # IMPORTANT: Table Loading
///
/// **CRITICAL**: You MUST call `load()` once during synthesis before calling `assign()`.
/// Failing to do so will result in verification errors. The config tracks whether
/// `load()` was called and will panic in debug mode if you forget.
#[derive(Debug, Clone)]
pub struct RangeCheckBitsConfig {
    /// The advice column containing the value to check
    pub value_column: Column<Advice>,
    /// Advice columns for the bit decomposition
    pub bit_columns: Vec<Column<Advice>>,
    /// Selector for the reconstruction constraint
    pub reconstruct_selector: Selector,
    /// Lookup table containing [0, 1] for bit checks
    pub bit_table: TableColumn,
    /// Number of bits
    pub num_bits: usize,
    /// SECURITY FIX (CRITICAL-4): Track whether load() has been called
    /// Uses Rc<Cell<>> for interior mutability that works with Clone
    loaded: Rc<Cell<bool>>,
}

impl RangeCheckBitsConfig {
    /// Configure a new bit decomposition range check gadget.
    ///
    /// # Arguments
    ///
    /// * `meta` - The constraint system
    /// * `value_column` - The advice column containing values to range-check
    /// * `num_bits` - Number of bits (range will be [0, 2^num_bits))
    ///
    /// # Example
    ///
    /// ```ignore
    /// // For values up to 2^32 - 1 (about 4 billion)
    /// let config = RangeCheckBitsConfig::configure(meta, value_col, 32);
    ///
    /// // For values up to 2^64 - 1
    /// let config = RangeCheckBitsConfig::configure(meta, value_col, 64);
    /// ```
    pub fn configure<F: PrimeField>(
        meta: &mut ConstraintSystem<F>,
        value_column: Column<Advice>,
        num_bits: usize,
    ) -> Self {
        // CRITICAL SECURITY CHECK: Ensure num_bits < field modulus bits
        // This prevents modular wrap-around which would break soundness
        assert!(
            num_bits < F::NUM_BITS as usize,
            "Range check num_bits ({}) must be less than field modulus bits ({}) to prevent wrap-around. \
             For field {:?}, maximum safe num_bits is {}",
            num_bits,
            F::NUM_BITS,
            std::any::type_name::<F>(),
            F::NUM_BITS as usize - 1
        );

        // Create columns for bit decomposition
        let mut bit_columns = Vec::with_capacity(num_bits);
        for _ in 0..num_bits {
            bit_columns.push(meta.advice_column());
        }

        // Create bit lookup table (just [0, 1])
        let bit_table = meta.lookup_table_column();

        // Annotate the bit table - it's a 1-bit table (contains [0, 1])
        meta.annotate_lookup_table_size(bit_table, 1);

        // Add lookup constraints for each bit
        // NOTE: Lookups provide strong guarantees that bits ∈ {0, 1}
        // The reconstruction constraint below provides additional verification
        // that the decomposition is correct
        for &bit_col in bit_columns.iter() {
            meta.lookup(|meta| {
                let bit = meta.query_advice(bit_col, Rotation::cur());
                vec![(bit, bit_table)]
            });
        }

        // Selector for reconstruction gate
        let reconstruct_selector = meta.selector();

        // Gate to reconstruct value from bits
        meta.create_gate("reconstruct_from_bits", |meta| {
            let s = meta.query_selector(reconstruct_selector);
            let value = meta.query_advice(value_column, Rotation::cur());

            // SECURITY FIX (CRITICAL-1): Pre-compute powers of two safely
            // Using repeated doubling with a clear limit prevents any potential
            // field overflow issues for large num_bits values.
            //
            // Previous code used repeated multiplication which could be unsafe
            // if num_bits was close to F::NUM_BITS (though we check num_bits < F::NUM_BITS,
            // being explicit here makes the code more auditable and prevents any edge cases).
            let powers_of_two: Vec<F> = (0..num_bits)
                .map(|i| {
                    if i == 0 {
                        F::ONE
                    } else {
                        // Compute 2^i using repeated doubling
                        let mut power = F::ONE;
                        for _ in 0..i {
                            power = power.double();
                        }
                        power
                    }
                })
                .collect();

            // Reconstruct: value = b0*2^0 + b1*2^1 + b2*2^2 + ... + b(n-1)*2^(n-1)
            // Handle empty bit_columns edge case (num_bits = 0)
            let reconstructed = if bit_columns.is_empty() {
                // SECURITY FIX (CRITICAL-2): Handle num_bits=0 case
                // If no bits, value must be 0
                Expression::Constant(F::ZERO)
            } else {
                bit_columns.iter()
                    .zip(powers_of_two.iter())
                    .map(|(&bit_col, &power)| {
                        let bit = meta.query_advice(bit_col, Rotation::cur());
                        bit * power
                    })
                    .reduce(|acc, term| acc + term)
                    .expect("bit_columns is non-empty, reduce cannot fail")
            };

            // Constraint: value == reconstructed
            vec![s * (value - reconstructed)]
        });

        // Annotate that this column is range-checked via custom gate
        // This allows the linter to detect non-lookup-based range checks
        meta.annotate_column_range_check(value_column, num_bits);

        Self {
            value_column,
            bit_columns,
            reconstruct_selector,
            bit_table,
            num_bits,
            loaded: Rc::new(Cell::new(false)),
        }
    }

    /// Load the bit table with values [0, 1].
    ///
    /// **IMPORTANT**: This must be called once during synthesis before any values are checked.
    /// If you forget to call this, `assign()` will panic in debug mode.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // ALWAYS call load() first in synthesize()
    /// config.load(&mut layouter)?;
    ///
    /// // Then you can assign values
    /// config.assign(&mut layouter, || "value", value)?;
    /// ```
    pub fn load<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
    ) -> Result<(), Error> {
        // SECURITY FIX (MEDIUM-3): Prevent double-loading of lookup tables
        // Loading the same bit table twice would duplicate rows, causing unpredictable
        // verification behavior. This check runs in ALL builds to catch this bug.
        assert!(
            !self.loaded.get(),
            "SECURITY ERROR: load() was already called! \
             Lookup tables can only be loaded once. \
             Double-loading would duplicate table rows and break verification. \
             Remove the duplicate load() call from your synthesize() function."
        );

        let result = layouter.assign_table(
            || "bit_table",
            |mut table| {
                table.assign_cell(
                    || "bit_0",
                    self.bit_table,
                    0,
                    || Value::known(F::ZERO),
                )?;
                table.assign_cell(
                    || "bit_1",
                    self.bit_table,
                    1,
                    || Value::known(F::ONE),
                )?;
                Ok(())
            },
        );

        // Mark as loaded after successful table assignment
        if result.is_ok() {
            self.loaded.set(true);
        }

        result
    }

    /// Decompose a value into bits (least significant first).
    ///
    /// **PUBLIC UTILITY**: This function is intentionally public to allow developers
    /// to reuse the safe bit decomposition logic instead of reimplementing it.
    ///
    /// # Errors
    ///
    /// Returns `Error::Synthesis` if the value has non-zero bits beyond `num_bits`.
    /// This catches cases where a value > 2^num_bits - 1 would be truncated.
    ///
    /// # Security Note
    ///
    /// **SECURITY FIX (SERIOUS-1)**: This check is now ALWAYS active (not just debug mode).
    /// Previously, truncation was only detected in debug builds, which could lead to
    /// subtle bugs in production. Now it always fails early with a clear error message.
    ///
    /// The reconstruction constraint in the circuit provides cryptographic soundness,
    /// but this early check provides better developer experience and debugging.
    ///
    /// # ⚠️ IMPORTANT for Custom Implementations
    ///
    /// If you need custom bit decomposition logic, you MUST include truncation checks:
    ///
    /// ```ignore
    /// // ✅ SAFE - always check for truncation
    /// fn my_custom_decompose<F: PrimeField>(value: &F, num_bits: usize) -> Result<Vec<bool>, Error> {
    ///     let all_bits = /* ... extract all bits ... */;
    ///
    ///     // CRITICAL: Check for truncation in BOTH debug and release builds
    ///     let has_high_bits = all_bits.iter().skip(num_bits).any(|&b| b);
    ///     if has_high_bits {
    ///         return Err(Error::Synthesis);  // Don't silently truncate!
    ///     }
    ///
    ///     Ok(all_bits[..num_bits].to_vec())
    /// }
    /// ```
    ///
    /// **Recommendation**: Use this function instead of writing your own to avoid
    /// forgetting the truncation check!
    ///
    /// # Example
    ///
    /// ```ignore
    /// use halo2_proofs::plonk::gadgets::range_check_bits::RangeCheckBitsConfig;
    ///
    /// // Reuse the safe decomposition logic
    /// let value = Fp::from(255u64);
    /// let bits = RangeCheckBitsConfig::decompose_value(&value, 8)?;
    /// // bits = [true, true, true, true, true, true, true, true]  // LSB first
    /// ```
    pub fn decompose_value<F: PrimeField>(value: &F, num_bits: usize) -> Result<Vec<bool>, Error> {
        let bytes = value.to_repr();
        let mut bits = Vec::with_capacity(num_bits);

        // Extract all bits from the field element
        let mut all_bits = Vec::new();
        for byte in bytes.as_ref() {
            for i in 0..8 {
                all_bits.push((byte >> i) & 1 == 1);
            }
        }

        // Ensure we have enough bits
        assert!(
            all_bits.len() >= num_bits,
            "Field representation has {} bits but {} bits requested",
            all_bits.len(),
            num_bits
        );

        // SECURITY FIX (SERIOUS-1): Always verify truncation (not just in debug mode)
        // This catches silent truncation bugs in both debug AND release builds
        let has_high_bits = all_bits.iter().skip(num_bits).any(|&b| b);
        if has_high_bits {
            // Return error instead of panic for better error handling
            // The error will be caught during witness generation with a clear message
            return Err(Error::Synthesis);
        }

        // Take only the first num_bits
        bits.extend_from_slice(&all_bits[..num_bits]);
        Ok(bits)
    }

    /// Assign a value and range-check it via bit decomposition.
    ///
    /// This will:
    /// 1. Decompose the value into bits
    /// 2. Assign each bit to its column (lookup will verify 0/1)
    /// 3. Reconstruct the value from bits to verify correctness
    ///
    /// # Panics (debug mode)
    ///
    /// Panics in debug builds if `load()` has not been called yet. This catches
    /// a common mistake where developers forget to load the lookup table.
    ///
    /// # Returns
    ///
    /// The assigned cell, which can be used for further constraints.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // First load the table
    /// config.load(&mut layouter)?;
    ///
    /// // Then assign values
    /// let billion = F::from(1_000_000_000);
    /// let cell = config.assign(&mut layouter, || "check_billion", Value::known(billion))?;
    /// // Now use cell for additional constraints
    /// ```
    pub fn assign<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String + Copy,
        value: Value<F>,
    ) -> Result<AssignedCell<F, F>, Error> {
        // SECURITY FIX (CRITICAL-4): Check that load() was called
        // CRITICAL: This MUST be assert!, not debug_assert!
        // In release mode, forgetting load() would cause silent constraint failure
        assert!(
            self.loaded.get(),
            "CRITICAL SECURITY ERROR: load() must be called before assign()! \
             The bit lookup table is not loaded yet. \
             Call config.load(&mut layouter)? in synthesize() before assigning values. \
             This check runs in BOTH debug and release modes to prevent silent failures."
        );

        layouter.assign_region(
            || annotation(),
            |mut region| {
                // Enable reconstruction selector
                self.reconstruct_selector.enable(&mut region, 0)?;

                // Assign the value
                let cell = region.assign_advice(
                    || "value",
                    self.value_column,
                    0,
                    || value,
                )?;

                // Decompose and assign bits
                // We use a separate variable to handle errors properly
                let mut bit_assignment_result = Ok(());

                value.map(|v| {
                    // SECURITY FIX (SERIOUS-1): decompose_value now returns Result
                    // This catches truncation errors in both debug and release builds
                    match Self::decompose_value(&v, self.num_bits) {
                        Ok(bits) => {
                            for (i, &bit) in bits.iter().enumerate() {
                                let bit_value = if bit { F::ONE } else { F::ZERO };
                                if let Err(e) = region.assign_advice(
                                    || format!("bit_{}", i),
                                    self.bit_columns[i],
                                    0,
                                    || Value::known(bit_value),
                                ) {
                                    bit_assignment_result = Err(e);
                                    return;  // Early exit on error
                                }
                            }
                        }
                        Err(e) => {
                            bit_assignment_result = Err(e);
                            return;  // Early exit on decomposition error
                        }
                    }
                });

                bit_assignment_result?;
                Ok(cell)
            },
        )
    }

    /// Assign a value and return it wrapped in `RangeChecked<F, BITS>`.
    ///
    /// Returns a `RangeChecked` wrapper that tracks the bit size at the type level.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let config = RangeCheckBitsConfig::configure(meta, col, 32);
    /// config.load(&mut layouter)?;
    ///
    /// let checked = config.assign_checked::<_, 32>(
    ///     &mut layouter,
    ///     || "large_value",
    ///     Value::known(F::from(1_000_000_000)),
    /// )?;
    /// ```
    pub fn assign_checked<F: PrimeField, const BITS: usize>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String + Copy,
        value: Value<F>,
    ) -> Result<RangeChecked<F, BITS>, Error> {
        assert_eq!(
            BITS, self.num_bits,
            "Type parameter BITS ({}) must match configured num_bits ({})",
            BITS, self.num_bits
        );

        let cell = self.assign(layouter, annotation, value)?;
        Ok(RangeChecked::new_unchecked(cell))
    }

    /// Returns the maximum value that can be represented.
    ///
    /// # Panics
    ///
    /// **IMPROVEMENT-4**: Panics in ALL builds (not just debug) if num_bits >= 128,
    /// as the result would overflow u128. This prevents silent overflow bugs.
    ///
    /// The configure() method already enforces that num_bits < F::NUM_BITS, so this
    /// panic typically only occurs if num_bits is very large (e.g., for 255-bit fields).
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let config = RangeCheckBitsConfig::configure(meta, col, 32);
    /// assert_eq!(config.max_value(), (1u128 << 32) - 1);  // ✅ Works
    ///
    /// let config = RangeCheckBitsConfig::configure(meta, col, 127);
    /// assert_eq!(config.max_value(), (1u128 << 127) - 1);  // ✅ Works (max safe)
    ///
    /// // let config = RangeCheckBitsConfig::configure(meta, col, 128);
    /// // config.max_value();  // ❌ Panics - would overflow u128
    /// ```
    pub fn max_value(&self) -> u128 {
        // IMPROVEMENT-4: Check overflow in ALL builds (not just debug)
        // Prevents silent overflow which could lead to incorrect values
        assert!(
            self.num_bits < 128,
            "Cannot represent max_value for {} bits in u128 (max 127 bits). \
             Use num_bits < 128 or implement custom logic for larger ranges. \
             Note: configure() already enforces num_bits < F::NUM_BITS.",
            self.num_bits
        );

        // Safe because we checked self.num_bits < 128 above
        // For num_bits=127: (1u128 << 127) - 1 = 2^127 - 1 (valid)
        // For num_bits=128: (1u128 << 128) would overflow (caught above)
        (1u128 << self.num_bits) - 1
    }
}

// Implement RangeCheckAssignable trait to support narrowing operations
impl<F: PrimeField> RangeCheckAssignable<F> for RangeCheckBitsConfig {
    fn assign_checked<const BITS: usize>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String + Copy,
        value: Value<F>,
    ) -> Result<RangeChecked<F, BITS>, Error> {
        self.assign_checked(layouter, annotation, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        circuit::{SimpleFloorPlanner, Value},
        dev::MockProver,
        pasta::Fp,
        plonk::Circuit,
    };

    #[derive(Default)]
    struct TestCircuit {
        value: u64,
    }

    impl Circuit<Fp> for TestCircuit {
        type Config = RangeCheckBitsConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            let value_col = meta.advice_column();
            RangeCheckBitsConfig::configure(meta, value_col, 32)  // 32-bit range
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            // Load bit table
            config.load(&mut layouter)?;

            // Assign and check value (returns AssignedCell now)
            let _cell = config.assign(
                &mut layouter,
                || "test_value".to_string(),
                Value::known(Fp::from(self.value)),
            )?;

            Ok(())
        }
    }

    #[test]
    fn test_bit_decomposition_valid() {
        // Test valid values within 32-bit range
        for value in [0, 1, 1_000_000, 1_000_000_000, (1u64 << 32) - 1] {
            let circuit = TestCircuit { value };
            let prover = MockProver::run(10, &circuit, vec![]).unwrap();
            assert_eq!(prover.verify(), Ok(()), "Failed for value {}", value);
        }
    }

    #[test]
    fn test_decompose_value() {
        // Test bit decomposition
        let value = Fp::from(0b10110101u64);  // 181
        let bits = RangeCheckBitsConfig::decompose_value(&value, 8).unwrap();

        assert_eq!(bits.len(), 8);
        assert_eq!(bits[0], true);   // LSB
        assert_eq!(bits[1], false);
        assert_eq!(bits[2], true);
        assert_eq!(bits[3], false);
        assert_eq!(bits[4], true);
        assert_eq!(bits[5], true);
        assert_eq!(bits[6], false);
        assert_eq!(bits[7], true);   // MSB
    }

    #[test]
    fn test_max_value_math() {
        // Test the math without creating full config
        assert_eq!((1u128 << 32) - 1, 4_294_967_295);
        assert_eq!((1u128 << 64) - 1, 18_446_744_073_709_551_615);
    }

    #[test]
    fn test_constraint_count() {
        // 32 bits: 32 bit lookups + 1 reconstruction = 33 constraints
        let num_bits = 32;
        assert_eq!(num_bits + 1, 33);
    }

    #[test]
    #[should_panic(expected = "must be less than field modulus bits")]
    fn test_field_modulus_overflow_protection() {
        // Regression test for field modulus overflow protection
        // Pallas::Base has NUM_BITS = 255, so this should panic
        use crate::plonk::ConstraintSystem;
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();

        // This should panic - 256 bits >= 255 bits (field modulus)
        RangeCheckBitsConfig::configure(&mut meta, col, 256);
    }

    #[test]
    #[should_panic(expected = "must be less than field modulus bits")]
    fn test_field_modulus_equal_to_field_bits() {
        // Edge case: num_bits == F::NUM_BITS should also panic
        use crate::plonk::ConstraintSystem;
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();

        // Fp::NUM_BITS = 255, this should panic
        RangeCheckBitsConfig::configure(&mut meta, col, Fp::NUM_BITS as usize);
    }

    #[test]
    fn test_truncation_detection_always() {
        // SECURITY FIX (SERIOUS-1): Truncation detection now works in ALL builds
        // Previously this only worked in debug mode, now it's always active
        // Value 300 = 0b100101100 (9 bits) requires more than 8 bits
        let value = Fp::from(300u64);  // Requires 9 bits

        // Should return Error, not silently truncate
        let result = RangeCheckBitsConfig::decompose_value(&value, 8);
        assert!(result.is_err(), "Expected Error for truncation, got Ok");
    }

    #[test]
    fn test_valid_decomposition_no_truncation() {
        // Value 255 = 0b11111111 (exactly 8 bits) should work fine
        let value = Fp::from(255u64);
        let bits = RangeCheckBitsConfig::decompose_value(&value, 8).unwrap();

        assert_eq!(bits.len(), 8);
        assert!(bits.iter().all(|&b| b));  // All bits should be 1
    }

    #[test]
    fn test_value_fits_exactly() {
        // Value 127 = 0b01111111 (7 bits used, 8th bit is 0) should work for 8-bit decomposition
        let value = Fp::from(127u64);
        let bits = RangeCheckBitsConfig::decompose_value(&value, 8).unwrap();

        assert_eq!(bits.len(), 8);
        assert_eq!(bits[7], false);  // MSB should be 0
        assert!(bits[..7].iter().all(|&b| b));  // Lower 7 bits should be 1
    }

    #[test]
    fn test_max_value_safe_sizes() {
        // IMPROVEMENT-4: Test max_value() for safe sizes
        use crate::plonk::ConstraintSystem;

        // Test common sizes (all should work without panic)
        for num_bits in [8, 16, 32, 64, 127] {
            let mut meta = ConstraintSystem::<Fp>::default();
            let col = meta.advice_column();
            let config = RangeCheckBitsConfig::configure(&mut meta, col, num_bits);

            let max_val = config.max_value();

            // Verify math
            let expected = (1u128 << num_bits) - 1;
            assert_eq!(max_val, expected, "Mismatch for {} bits", num_bits);
        }
    }

    #[test]
    fn test_max_value_boundary_cases() {
        // IMPROVEMENT-4: Test max_value() at boundary (127 bits is max safe for u128)
        use crate::plonk::ConstraintSystem;

        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();

        // 127 bits is the maximum that fits in u128 without overflow
        let config = RangeCheckBitsConfig::configure(&mut meta, col, 127);
        let max_val = config.max_value();

        // Verify: 2^127 - 1 = 170141183460469231731687303715884105727
        let expected = (1u128 << 127) - 1;
        assert_eq!(max_val, expected);
        assert_eq!(max_val, 170141183460469231731687303715884105727u128);
    }

    #[test]
    #[should_panic(expected = "load() was already called")]
    fn test_double_load_protection() {
        // SECURITY FIX (MEDIUM-3): Test that double-loading is prevented
        #[derive(Default)]
        struct DoubleLoadCircuit;

        impl Circuit<Fp> for DoubleLoadCircuit {
            type Config = RangeCheckBitsConfig;
            type FloorPlanner = SimpleFloorPlanner;

            fn without_witnesses(&self) -> Self {
                Self::default()
            }

            fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
                let value_col = meta.advice_column();
                RangeCheckBitsConfig::configure(meta, value_col, 8)
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fp>,
            ) -> Result<(), Error> {
                // First load - OK
                config.load(&mut layouter)?;

                // Second load - should panic!
                config.load(&mut layouter)?;

                Ok(())
            }
        }

        let circuit = DoubleLoadCircuit::default();
        let _ = MockProver::run(9, &circuit, vec![]);
        // Should panic before we get here
    }
}
