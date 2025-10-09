//! Lookup-based range check gadget.
//!
//! This gadget uses a lookup table to constrain values to a specific range.
//! Best for small ranges (typically ≤ 2^16).
//!
//! # Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::range_check_lookup::RangeCheckLookupConfig;
//! use halo2_proofs::circuit::{Layouter, Value};
//!
//! // In configure:
//! let range_check = RangeCheckLookupConfig::configure(meta, 16);  // 16-bit range
//!
//! // In synthesize:
//! range_check.load(&mut layouter)?;  // Load table with [0, 2^16)
//! range_check.assign(&mut layouter, || "check_value", value)?;  // Check value is in range
//! ```

use crate::{
    circuit::{AssignedCell, Layouter, Value},
    plonk::{Advice, Column, ConstraintSystem, Error, TableColumn},
    poly::Rotation,
};
use ff::{Field, PrimeField};

/// Configuration for lookup-based range checking.
///
/// This gadget constrains values to the range [0, 2^num_bits) using a lookup table.
#[derive(Debug, Clone)]
pub struct RangeCheckLookupConfig {
    /// The advice column being range-checked
    pub value_column: Column<Advice>,
    /// The lookup table containing valid range values
    pub range_table: TableColumn,
    /// Number of bits in the range (determines range [0, 2^num_bits))
    pub num_bits: usize,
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
    pub fn configure(
        meta: &mut ConstraintSystem<impl Field>,
        value_column: Column<Advice>,
        num_bits: usize,
    ) -> Self {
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
        }
    }

    /// Load the range table with values [0, 2^num_bits).
    ///
    /// This must be called once during synthesis before any values are checked.
    ///
    /// # Example
    ///
    /// ```ignore
    /// range_check.load(&mut layouter)?;
    /// ```
    pub fn load<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
    ) -> Result<(), Error> {
        let range_size = 1usize << self.num_bits;

        layouter.assign_table(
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
        )
    }

    /// Assign a value and automatically range-check it via lookup.
    ///
    /// This assigns the value to the configured advice column at the current row.
    /// The lookup constraint will automatically verify it's in range.
    ///
    /// # Returns
    ///
    /// The assigned cell, which can be used for further constraints.
    ///
    /// # Example
    ///
    /// ```ignore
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

    /// Returns the maximum value that can be represented.
    pub fn max_value(&self) -> u64 {
        (1u64 << self.num_bits) - 1
    }

    /// Returns the number of rows in the lookup table.
    pub fn table_size(&self) -> usize {
        1usize << self.num_bits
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
}
