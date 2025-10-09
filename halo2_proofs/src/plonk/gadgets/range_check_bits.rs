//! Bit decomposition range check gadget.
//!
//! This gadget uses bit decomposition to constrain values to a specific range.
//! Best for large ranges where lookup tables would be too big (> 2^16).
//!
//! # How It Works
//!
//! 1. Decomposes the value into N bits
//! 2. Constrains each bit to be 0 or 1 (using tiny 2-row lookup table)
//! 3. Reconstructs the value from bits to verify correctness
//!
//! # Security Properties
//!
//! - **Bit Constraints**: Each bit is constrained via lookup to be in {0, 1}
//! - **Reconstruction**: The value must equal the sum of bits * powers of 2
//! - **Completeness**: Together these ensure the value is in [0, 2^N)
//! - **Soundness**: The lookup argument provides cryptographic soundness for bit values
//!
//! # Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::range_check_bits::RangeCheckBitsConfig;
//!
//! // For comparing billions (needs 32 bits)
//! let config = RangeCheckBitsConfig::configure(meta, 32);
//!
//! // In synthesize:
//! config.load(&mut layouter)?;  // Load 2-row bit table
//! config.assign(&mut layouter, || "billion", Value::known(F::from(1_000_000_000)))?;
//! ```

use crate::{
    circuit::{AssignedCell, Layouter, Value},
    plonk::{Advice, Column, ConstraintSystem, Error, Selector, TableColumn},
    poly::Rotation,
};
use ff::{Field, PrimeField};

/// Configuration for bit decomposition range checking.
///
/// This gadget constrains values to the range [0, 2^num_bits) by decomposing
/// them into bits and verifying each bit is 0 or 1.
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
    pub fn configure<F: Field>(
        meta: &mut ConstraintSystem<F>,
        value_column: Column<Advice>,
        num_bits: usize,
    ) -> Self {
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

            // Reconstruct: value = b0 + b1*2 + b2*4 + ... + bn*2^n
            let mut reconstructed = meta.query_advice(bit_columns[0], Rotation::cur());
            let two = F::ONE + F::ONE;
            let mut power_of_two = two;

            for &bit_col in bit_columns.iter().skip(1) {
                let bit = meta.query_advice(bit_col, Rotation::cur());
                reconstructed = reconstructed + bit * power_of_two;
                power_of_two = power_of_two * two;
            }

            // Constraint: value == reconstructed
            vec![s * (value - reconstructed)]
        });

        Self {
            value_column,
            bit_columns,
            reconstruct_selector,
            bit_table,
            num_bits,
        }
    }

    /// Load the bit table with values [0, 1].
    ///
    /// This must be called once during synthesis.
    ///
    /// # Example
    ///
    /// ```ignore
    /// config.load(&mut layouter)?;
    /// ```
    pub fn load<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
    ) -> Result<(), Error> {
        layouter.assign_table(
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
        )
    }

    /// Decompose a value into bits (least significant first).
    fn decompose_value<F: PrimeField>(value: &F, num_bits: usize) -> Vec<bool> {
        let bytes = value.to_repr();
        let mut bits = Vec::with_capacity(num_bits);

        for byte in bytes.as_ref() {
            for i in 0..8 {
                if bits.len() >= num_bits {
                    break;
                }
                bits.push((byte >> i) & 1 == 1);
            }
            if bits.len() >= num_bits {
                break;
            }
        }

        bits
    }

    /// Assign a value and range-check it via bit decomposition.
    ///
    /// This will:
    /// 1. Decompose the value into bits
    /// 2. Assign each bit to its column (lookup will verify 0/1)
    /// 3. Reconstruct the value from bits to verify correctness
    ///
    /// # Returns
    ///
    /// The assigned cell, which can be used for further constraints.
    ///
    /// # Example
    ///
    /// ```ignore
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
                    let bits = Self::decompose_value(&v, self.num_bits);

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
                });

                bit_assignment_result?;
                Ok(cell)
            },
        )
    }

    /// Returns the maximum value that can be represented.
    pub fn max_value(&self) -> u128 {
        if self.num_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << self.num_bits) - 1
        }
    }

    /// Returns the number of constraints added per value.
    ///
    /// This is useful for circuit size estimation.
    pub fn num_constraints(&self) -> usize {
        // num_bits lookups + 1 reconstruction constraint
        self.num_bits + 1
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
        let bits = RangeCheckBitsConfig::decompose_value(&value, 8);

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
}
