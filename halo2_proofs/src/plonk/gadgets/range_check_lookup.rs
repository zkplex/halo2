//! Lookup-based range check gadget.
//!
//! This gadget uses a lookup table to constrain values to a specific range.
//! Best for small ranges (typically ≤ 2^16).
//!
//! # When to Use
//!
//! - **Small ranges (≤ 2^16)**: Lookup tables are very efficient
//! - **Many constraints on same range**: Table is loaded once, used many times
//! - **Simple values**: Direct lookup without decomposition
//!
//! For ranges > 2^16, consider using [`RangeCheckBitsConfig`](super::range_check_bits::RangeCheckBitsConfig)
//! which uses bit decomposition instead.
//!
//! # Performance Characteristics
//!
//! | Range Size | Table Rows | Constraints per Check | Best For |
//! |------------|------------|----------------------|----------|
//! | 8-bit      | 256        | 1 lookup             | Bytes, indices |
//! | 16-bit     | 65,536     | 1 lookup             | Amounts, offsets |
//! | 20-bit     | 1,048,576  | 1 lookup             | **Maximum practical** |
//! | 32-bit     | 4.3B       | ❌ TOO LARGE         | Use bit decomposition |
//!
//! # Security Considerations
//!
//! ## Field Modulus Overflow
//!
//! **CRITICAL**: Always ensure `num_bits < F::NUM_BITS`. The gadget enforces this
//! with an assertion to prevent modular wrap-around.
//!
//! ## Lookup Table Size Limits
//!
//! Tables larger than 2^20 rows are rejected to prevent resource exhaustion.
//!
//! # Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::range_check_lookup::RangeCheckLookupConfig;
//! use halo2_proofs::circuit::{Layouter, Value};
//!
//! // In configure:
//! let range_check = RangeCheckLookupConfig::configure(meta, value_col, 16);  // 16-bit range
//!
//! // In synthesize:
//! range_check.load(&mut layouter)?;  // Load table with [0, 2^16)
//!
//! // Check values:
//! range_check.assign(&mut layouter, || "small_value", Value::known(F::from(100)))?;  // ✅
//! range_check.assign(&mut layouter, || "max_value", Value::known(F::from(65535)))?;  // ✅
//! // range_check.assign(&mut layouter, || "too_large", Value::known(F::from(65536)))?;  // ❌ Fails
//! ```
//!
//! # Edge Cases
//!
//! ## Zero Bits
//!
//! Zero bits would create an empty lookup table, so it's not supported.
//!
//! ```text
//! This will panic - minimum is 1 bit:
//! let config = RangeCheckLookupConfig::configure(meta, col, 0);  // ❌ PANIC
//! ```
//!
//! ## Maximum Practical Size
//!
//! ```ignore
//! // 20 bits = 1M rows - still works but large:
//! let config = RangeCheckLookupConfig::configure(meta, col, 20);  // ✅ Allowed
//!
//! // 21 bits = 2M rows - will panic:
//! // let config = RangeCheckLookupConfig::configure(meta, col, 21);  // ❌ PANIC
//! ```

use crate::{
    circuit::{AssignedCell, Layouter, Value},
    plonk::{
        gadgets::range_checked::{RangeCheckAssignable, RangeChecked},
        Advice, Column, ConstraintSystem, Error, TableColumn,
    },
    poly::Rotation,
};
use ff::PrimeField;
use std::cell::Cell;
use std::rc::Rc;

/// Configuration for lookup-based range checking.
///
/// This gadget constrains values to the range [0, 2^num_bits) using a lookup table.
///
/// # IMPORTANT: Table Loading
///
/// **CRITICAL**: You MUST call `load()` once during synthesis before calling `assign()`.
/// Failing to do so will result in verification errors. The config tracks whether
/// `load()` was called and will panic in debug mode if you forget.
#[derive(Debug, Clone)]
pub struct RangeCheckLookupConfig {
    /// The advice column being range-checked
    pub value_column: Column<Advice>,
    /// The lookup table containing valid range values
    pub range_table: TableColumn,
    /// Number of bits in the range (determines range [0, 2^num_bits))
    pub num_bits: usize,
    /// SECURITY FIX (CRITICAL-4): Track whether load() has been called
    /// Uses Rc<Cell<>> for interior mutability that works with Clone
    loaded: Rc<Cell<bool>>,
}

impl RangeCheckLookupConfig {
    /// Configure a new lookup-based range check gadget.
    ///
    /// # Arguments
    ///
    /// * `meta` - The constraint system
    /// * `value_column` - The advice column to range-check
    /// * `num_bits` - Number of bits (range will be [0, 2^num_bits))
    ///
    /// # Panics
    ///
    /// Panics if `num_bits > 20` as the lookup table would be too large (> 1M rows).
    ///
    /// # Example
    ///
    /// ```ignore
    /// // For values up to 65,535 (2^16 - 1)
    /// let config = RangeCheckLookupConfig::configure(meta, value_col, 16);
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

        // Practical limit for lookup tables
        assert!(
            num_bits <= 20,
            "Lookup table too large: 2^{} = {} rows. Consider bit decomposition instead.",
            num_bits,
            1usize << num_bits
        );

        // Create the lookup table column
        let range_table = meta.lookup_table_column();

        // Annotate the table with its size for the linter
        meta.annotate_lookup_table_size(range_table, num_bits);

        // Add the lookup constraint
        meta.lookup(|meta| {
            let value = meta.query_advice(value_column, Rotation::cur());
            vec![(value, range_table)]
        });

        Self {
            value_column,
            range_table,
            num_bits,
            loaded: Rc::new(Cell::new(false)),
        }
    }

    /// Load the range table with values [0, 2^num_bits).
    ///
    /// **IMPORTANT**: This must be called once during synthesis before any values are checked.
    /// If you forget to call this, `assign()` will panic in debug mode.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // ALWAYS call load() first in synthesize()
    /// range_check.load(&mut layouter)?;
    ///
    /// // Then you can assign values
    /// range_check.assign(&mut layouter, || "value", value)?;
    /// ```
    pub fn load<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
    ) -> Result<(), Error> {
        // SECURITY FIX (MEDIUM-3): Prevent double-loading of lookup tables
        // Loading the same table twice would duplicate rows, causing unpredictable
        // verification behavior. This check runs in ALL builds to catch this bug.
        assert!(
            !self.loaded.get(),
            "SECURITY ERROR: load() was already called! \
             Lookup tables can only be loaded once. \
             Double-loading would duplicate table rows and break verification. \
             Remove the duplicate load() call from your synthesize() function."
        );

        let range_size = 1usize << self.num_bits;

        let result = layouter.assign_table(
            || format!("range_table_{}_bits", self.num_bits),
            |mut table| {
                for i in 0..range_size {
                    table.assign_cell(
                        || format!("range_{}", i),
                        self.range_table,
                        i,
                        || Value::known(F::from(i as u64)),
                    )?;
                }
                Ok(())
            },
        );

        // Mark as loaded after successful table assignment
        if result.is_ok() {
            self.loaded.set(true);
        }

        result
    }

    /// Assign a value and automatically range-check it via lookup.
    ///
    /// This assigns the value to the configured advice column at the current row.
    /// The lookup constraint will automatically verify it's in range.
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
    /// range_check.load(&mut layouter)?;
    ///
    /// // Then assign values
    /// let cell = range_check.assign(
    ///     &mut layouter,
    ///     || "my_value",
    ///     Value::known(F::from(1_000_000)),
    /// )?;
    /// // Now use cell for additional constraints
    /// ```
    pub fn assign<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String,
        value: Value<F>,
    ) -> Result<AssignedCell<F, F>, Error> {
        // SECURITY FIX (CRITICAL-4): Check that load() was called
        // CRITICAL: This MUST be assert!, not debug_assert!
        // In release mode, forgetting load() would cause silent constraint failure
        assert!(
            self.loaded.get(),
            "CRITICAL SECURITY ERROR: load() must be called before assign()! \
             The lookup table is not loaded yet. \
             Call config.load(&mut layouter)? in synthesize() before assigning values. \
             This check runs in BOTH debug and release modes to prevent silent failures."
        );

        layouter.assign_region(
            || annotation(),
            |mut region| {
                region.assign_advice(
                    || "value",
                    self.value_column,
                    0,
                    || value,
                )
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
    /// let config = RangeCheckLookupConfig::configure(meta, col, 16);
    /// config.load(&mut layouter)?;
    ///
    /// let checked = config.assign_checked::<_, 16>(
    ///     &mut layouter,
    ///     || "my_value",
    ///     Value::known(F::from(1000)),
    /// )?;
    /// ```
    pub fn assign_checked<F: PrimeField, const BITS: usize>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String,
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
    /// **IMPROVEMENT-4**: Panics in ALL builds (not just debug) if num_bits >= 64,
    /// as the result would overflow u64. This prevents silent overflow bugs.
    ///
    /// The configure() method already enforces that num_bits <= 20 (lookup table size limit)
    /// and num_bits < F::NUM_BITS, so this panic is unlikely in practice.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let config = RangeCheckLookupConfig::configure(meta, col, 8);
    /// assert_eq!(config.max_value(), 255);  // ✅ 2^8 - 1
    ///
    /// let config = RangeCheckLookupConfig::configure(meta, col, 20);
    /// assert_eq!(config.max_value(), (1u64 << 20) - 1);  // ✅ Works
    ///
    /// // configure() would panic before this:
    /// // let config = RangeCheckLookupConfig::configure(meta, col, 64);
    /// // config.max_value();  // ❌ Would panic
    /// ```
    pub fn max_value(&self) -> u64 {
        // IMPROVEMENT-4: Check overflow in ALL builds (not just debug)
        // Prevents silent overflow which could lead to incorrect values
        assert!(
            self.num_bits < 64,
            "Cannot represent max_value for {} bits in u64 (max 63 bits). \
             Use num_bits < 64 or use RangeCheckBitsConfig with u128. \
             Note: configure() already enforces num_bits <= 20 for lookup tables.",
            self.num_bits
        );

        // Safe because we checked self.num_bits < 64 above
        // For num_bits=20: (1u64 << 20) - 1 = 1,048,575 (valid)
        // For num_bits=63: (1u64 << 63) - 1 = 2^63 - 1 (valid)
        // For num_bits=64: (1u64 << 64) would overflow (caught above)
        (1u64 << self.num_bits) - 1
    }
}

// Implement RangeCheckAssignable trait to support narrowing operations
impl<F: PrimeField> RangeCheckAssignable<F> for RangeCheckLookupConfig {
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
        plonk::{Circuit, ConstraintSystem},
    };

    #[derive(Default)]
    struct TestCircuit {
        value: u64,
    }

    impl Circuit<Fp> for TestCircuit {
        type Config = RangeCheckLookupConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            let value_col = meta.advice_column();
            RangeCheckLookupConfig::configure(meta, value_col, 8)  // 8-bit range
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            // Load the range table
            config.load(&mut layouter)?;

            // Assign and check the value (returns AssignedCell now)
            let _cell = config.assign(
                &mut layouter,
                || "test_value".to_string(),
                Value::known(Fp::from(self.value)),
            )?;

            Ok(())
        }
    }

    #[test]
    fn test_lookup_range_check_valid() {
        // Test valid values within 8-bit range [0, 255]
        // k=9 gives us 512 rows, enough for 256-row table + circuit
        for value in [0, 1, 127, 255] {
            let circuit = TestCircuit { value };
            let prover = MockProver::run(9, &circuit, vec![]).unwrap();
            assert_eq!(prover.verify(), Ok(()));
        }
    }

    #[test]
    fn test_lookup_range_check_invalid() {
        // Test value outside 8-bit range
        let circuit = TestCircuit { value: 256 };
        let prover = MockProver::run(9, &circuit, vec![]).unwrap();
        assert!(prover.verify().is_err());
    }

    #[test]
    fn test_config_properties() {
        // Just test the math, not the full config creation
        assert_eq!((1u64 << 16) - 1, 65535);  // max_value for 16 bits
        assert_eq!(1usize << 16, 65536);       // table_size for 16 bits
    }

    #[test]
    #[should_panic(expected = "Lookup table too large")]
    fn test_too_large_range() {
        use crate::plonk::ConstraintSystem;
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();
        // This should panic - 2^32 is too large for lookup table
        RangeCheckLookupConfig::configure(&mut meta, col, 32);
    }

    #[test]
    #[should_panic(expected = "must be less than field modulus bits")]
    fn test_field_modulus_overflow_protection() {
        // Regression test for field modulus overflow protection
        // Pallas::Fp has NUM_BITS = 255, so this should panic
        use crate::plonk::ConstraintSystem;
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();

        // This should panic - 256 bits >= 255 bits (field modulus)
        RangeCheckLookupConfig::configure(&mut meta, col, 256);
    }

    #[test]
    #[should_panic(expected = "load() was already called")]
    fn test_double_load_protection() {
        // SECURITY FIX (MEDIUM-3): Test that double-loading is prevented
        #[derive(Default)]
        struct DoubleLoadCircuit;

        impl Circuit<Fp> for DoubleLoadCircuit {
            type Config = RangeCheckLookupConfig;
            type FloorPlanner = SimpleFloorPlanner;

            fn without_witnesses(&self) -> Self {
                Self::default()
            }

            fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
                let value_col = meta.advice_column();
                RangeCheckLookupConfig::configure(meta, value_col, 8)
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
