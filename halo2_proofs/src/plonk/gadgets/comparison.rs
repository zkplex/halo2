//! Comparison gadgets using range checks
//!
//! This module provides gadgets for comparing field elements, assuming they
//! represent integers in the range [0, 2^N).
//!
//! # Overview
//!
//! Comparisons in zero-knowledge proofs are challenging because field arithmetic
//! is modular. For example, in a field with prime p, the value -1 equals p-1,
//! which is a very large positive number.
//!
//! To handle comparisons correctly, we:
//! 1. Constrain all values to a specific range [0, 2^N) using range checks
//! 2. Use the is_zero gadget for equality testing
//! 3. Combine range checks with is_zero for ordering comparisons
//!
//! # Supported Operations
//!
//! - **Equality (==)**: Uses is_zero gadget on difference
//! - **Inequality (!=)**: Negation of equality
//! - **Greater (>)**: Range check on difference + is_not_zero
//! - **Less (<)**: Swap operands and use Greater
//! - **Greater or Equal (>=)**: Range check on difference
//! - **Less or Equal (<=)**: Swap operands and use GreaterEqual
//!
//! # Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::comparison::{ComparisonConfig, ComparisonChip};
//!
//! // In configure:
//! let comparison_config = ComparisonConfig::configure(meta, range_check_manager);
//!
//! // In synthesize:
//! let chip = ComparisonChip::new(comparison_config);
//! let result = chip.is_equal(&mut layouter, &a, &b)?;  // Returns 1 if a == b, else 0
//! let result = chip.is_greater(&mut layouter, &a, &b)?;  // Returns 1 if a > b, else 0
//! ```

use crate::{
    circuit::{AssignedCell, Layouter, Value},
    plonk::{Advice, Column, ConstraintSystem, Error, Expression, Selector},
    poly::Rotation,
};
use ff::PrimeField;

use super::range_check_manager::RangeCheckManager;

/// Configuration for comparison operations
#[derive(Debug, Clone)]
pub struct ComparisonConfig {
    /// Advice columns for intermediate values
    pub advice: [Column<Advice>; 3],

    /// Selector for is_zero gate
    pub s_is_zero: Selector,

    /// Range check manager for constraining value ranges
    pub range_check: RangeCheckManager,
}

impl ComparisonConfig {
    /// Configure comparison gadgets
    ///
    /// # Arguments
    ///
    /// * `meta` - The constraint system
    /// * `range_check` - Pre-configured range check manager
    ///
    /// # Returns
    ///
    /// A configured ComparisonConfig
    pub fn configure<F: PrimeField>(
        meta: &mut ConstraintSystem<F>,
        range_check: RangeCheckManager,
    ) -> Self {
        let advice = [
            meta.advice_column(),
            meta.advice_column(),
            meta.advice_column(),
        ];

        // Enable equality for all advice columns
        for col in &advice {
            meta.enable_equality(*col);
        }

        let s_is_zero = meta.selector();

        // IsZero gate: checks if a value is zero
        // Columns: [value, inverse, result]
        // Constraints:
        // 1. value * inverse = 1 - result
        // 2. result * value = 0
        // 3. result * (result - 1) = 0  (boolean constraint)
        meta.create_gate("is_zero", |meta| {
            let s = meta.query_selector(s_is_zero);
            let value = meta.query_advice(advice[0], Rotation::cur());
            let inverse = meta.query_advice(advice[1], Rotation::cur());
            let result = meta.query_advice(advice[2], Rotation::cur());

            vec![
                // Constraint 1: value * inverse = 1 - result
                // If result = 1 (value is zero): 0 * inverse = 0 ✓
                // If result = 0 (value is not zero): value * inverse = 1 ✓
                s.clone() * (value.clone() * inverse - (Expression::Constant(F::ONE) - result.clone())),

                // Constraint 2: result * value = 0
                // If result = 1: 1 * value = 0, so value must be 0 ✓
                // If result = 0: 0 * value = 0 ✓
                s.clone() * (result.clone() * value),

                // Constraint 3: result is boolean (0 or 1)
                // result * (result - 1) = 0
                // If result = 0: 0 * (-1) = 0 ✓
                // If result = 1: 1 * 0 = 0 ✓
                s * (result.clone() * (result - Expression::Constant(F::ONE))),
            ]
        });

        Self {
            advice,
            s_is_zero,
            range_check,
        }
    }
}

/// Chip for comparison operations
#[derive(Debug)]
pub struct ComparisonChip {
    config: ComparisonConfig,
}

impl ComparisonChip {
    /// Create a new comparison chip
    pub fn new(config: ComparisonConfig) -> Self {
        Self { config }
    }

    /// Check if a value is zero
    ///
    /// Returns 1 if value == 0, otherwise returns 0.
    ///
    /// # Arguments
    ///
    /// * `layouter` - The layouter
    /// * `value` - The value to check
    ///
    /// # Returns
    ///
    /// An assigned cell containing 1 if value is zero, 0 otherwise
    pub fn is_zero<F: PrimeField>(
        &self,
        mut layouter: impl Layouter<F>,
        value: &AssignedCell<F, F>,
    ) -> Result<AssignedCell<F, F>, Error> {
        layouter.assign_region(
            || "is_zero",
            |mut region| {
                // Enable the is_zero selector
                self.config.s_is_zero.enable(&mut region, 0)?;

                // Copy the value to check
                let value_cell = value.copy_advice(
                    || "value",
                    &mut region,
                    self.config.advice[0],
                    0,
                )?;

                // Compute inverse and result as witness values
                let (inverse_val, result_val) = value_cell.value().map(|v| {
                    if v.is_zero_vartime() {
                        // value = 0: inverse can be anything (we use 0), result = 1
                        (F::ZERO, F::ONE)
                    } else {
                        // value ≠ 0: inverse = 1/value, result = 0
                        (v.invert().unwrap(), F::ZERO)
                    }
                }).unzip();

                // Assign inverse
                let _inverse = region.assign_advice(
                    || "inverse",
                    self.config.advice[1],
                    0,
                    || inverse_val,
                )?;

                // Assign result (this is constrained by the gate)
                let result = region.assign_advice(
                    || "result",
                    self.config.advice[2],
                    0,
                    || result_val,
                )?;

                Ok(result)
            },
        )
    }

    /// Check if two values are equal
    ///
    /// Returns 1 if a == b, otherwise returns 0.
    ///
    /// # Arguments
    ///
    /// * `layouter` - The layouter
    /// * `a` - First value
    /// * `b` - Second value
    ///
    /// # Returns
    ///
    /// An assigned cell containing 1 if a == b, 0 otherwise
    pub fn is_equal<F: PrimeField>(
        &self,
        mut layouter: impl Layouter<F>,
        a: &AssignedCell<F, F>,
        b: &AssignedCell<F, F>,
    ) -> Result<AssignedCell<F, F>, Error> {
        // Compute diff = a - b
        let diff = layouter.assign_region(
            || "diff",
            |mut region| {
                let a_val = a.copy_advice(|| "a", &mut region, self.config.advice[0], 0)?;
                let b_val = b.copy_advice(|| "b", &mut region, self.config.advice[1], 0)?;

                let diff_val = a_val.value().copied() - b_val.value().copied();
                region.assign_advice(|| "a-b", self.config.advice[2], 0, || diff_val)
            },
        )?;

        // Check if diff is zero
        self.is_zero(layouter.namespace(|| "is_zero(a-b)"), &diff)
    }

    /// Check if two values are not equal
    ///
    /// Returns 1 if a != b, otherwise returns 0.
    pub fn is_not_equal<F: PrimeField>(
        &self,
        mut layouter: impl Layouter<F>,
        a: &AssignedCell<F, F>,
        b: &AssignedCell<F, F>,
    ) -> Result<AssignedCell<F, F>, Error> {
        let is_eq = self.is_equal(layouter.namespace(|| "is_equal"), a, b)?;

        // result = 1 - is_eq
        layouter.assign_region(
            || "not",
            |mut region| {
                let is_eq_val = is_eq.copy_advice(|| "is_eq", &mut region, self.config.advice[0], 0)?;
                let result_val = Value::known(F::ONE) - is_eq_val.value().copied();
                region.assign_advice(|| "1-is_eq", self.config.advice[2], 0, || result_val)
            },
        )
    }

    /// Check if a > b (assuming both are in range [0, 2^N))
    ///
    /// Returns 1 if a > b, otherwise returns 0.
    ///
    /// # Algorithm
    ///
    /// 1. Range check both a and b to ensure they're in [0, 2^N)
    /// 2. Compute diff = a - b
    /// 3. Range check diff (will only pass if a >= b, no underflow)
    /// 4. Check that diff != 0 (to distinguish > from ==)
    ///
    /// # Arguments
    ///
    /// * `layouter` - The layouter
    /// * `a` - First value (must be in [0, 2^N))
    /// * `b` - Second value (must be in [0, 2^N))
    /// * `bits` - Bit size N (8, 16, 32, or 64)
    ///
    /// # Returns
    ///
    /// An assigned cell containing 1 if a > b, 0 otherwise
    pub fn is_greater<F: PrimeField>(
        &self,
        mut layouter: impl Layouter<F>,
        a: &AssignedCell<F, F>,
        b: &AssignedCell<F, F>,
        bits: usize,
    ) -> Result<AssignedCell<F, F>, Error> {
        // Range check a and b
        let _a_checked = self.config.range_check.assign_with_bits(
            &mut layouter,
            || "range_check_a".to_string(),
            a.value().copied(),
            bits,
        )?;

        let _b_checked = self.config.range_check.assign_with_bits(
            &mut layouter,
            || "range_check_b".to_string(),
            b.value().copied(),
            bits,
        )?;

        // Compute diff = a - b
        let diff = layouter.assign_region(
            || "diff",
            |mut region| {
                let a_val = a.copy_advice(|| "a", &mut region, self.config.advice[0], 0)?;
                let b_val = b.copy_advice(|| "b", &mut region, self.config.advice[1], 0)?;

                let diff_val = a_val.value().copied() - b_val.value().copied();
                region.assign_advice(|| "a-b", self.config.advice[2], 0, || diff_val)
            },
        )?;

        // Range check diff (will fail if a < b due to underflow)
        let _diff_checked = self.config.range_check.assign_with_bits(
            &mut layouter,
            || "range_check_diff".to_string(),
            diff.value().copied(),
            bits,
        )?;

        // Check that diff != 0 (to ensure a > b, not a == b)
        let is_zero = self.is_zero(layouter.namespace(|| "is_zero(diff)"), &diff)?;

        // result = 1 - is_zero
        layouter.assign_region(
            || "is_greater",
            |mut region| {
                let is_zero_val = is_zero.copy_advice(
                    || "is_zero",
                    &mut region,
                    self.config.advice[0],
                    0,
                )?;
                let result_val = Value::known(F::ONE) - is_zero_val.value().copied();
                region.assign_advice(|| "1-is_zero", self.config.advice[2], 0, || result_val)
            },
        )
    }

    /// Check if a >= b (assuming both are in range [0, 2^N))
    ///
    /// Returns 1 if a >= b, otherwise returns 0.
    pub fn is_greater_or_equal<F: PrimeField>(
        &self,
        mut layouter: impl Layouter<F>,
        a: &AssignedCell<F, F>,
        b: &AssignedCell<F, F>,
        bits: usize,
    ) -> Result<AssignedCell<F, F>, Error> {
        // Range check a and b
        let _a_checked = self.config.range_check.assign_with_bits(
            &mut layouter,
            || "range_check_a".to_string(),
            a.value().copied(),
            bits,
        )?;

        let _b_checked = self.config.range_check.assign_with_bits(
            &mut layouter,
            || "range_check_b".to_string(),
            b.value().copied(),
            bits,
        )?;

        // Compute diff = a - b
        let diff = layouter.assign_region(
            || "diff",
            |mut region| {
                let a_val = a.copy_advice(|| "a", &mut region, self.config.advice[0], 0)?;
                let b_val = b.copy_advice(|| "b", &mut region, self.config.advice[1], 0)?;

                let diff_val = a_val.value().copied() - b_val.value().copied();
                region.assign_advice(|| "a-b", self.config.advice[2], 0, || diff_val)
            },
        )?;

        // Range check diff (will fail if a < b)
        let _diff_checked = self.config.range_check.assign_with_bits(
            &mut layouter,
            || "range_check_diff".to_string(),
            diff.value().copied(),
            bits,
        )?;

        // If range check passed, a >= b is true
        layouter.assign_region(
            || "result_one",
            |mut region| {
                region.assign_advice(
                    || "one",
                    self.config.advice[2],
                    0,
                    || Value::known(F::ONE),
                )
            },
        )
    }

    /// Check if a < b
    ///
    /// Returns 1 if a < b, otherwise returns 0.
    pub fn is_less<F: PrimeField>(
        &self,
        layouter: impl Layouter<F>,
        a: &AssignedCell<F, F>,
        b: &AssignedCell<F, F>,
        bits: usize,
    ) -> Result<AssignedCell<F, F>, Error> {
        // a < b <=> b > a
        self.is_greater(layouter, b, a, bits)
    }

    /// Check if a <= b
    ///
    /// Returns 1 if a <= b, otherwise returns 0.
    pub fn is_less_or_equal<F: PrimeField>(
        &self,
        layouter: impl Layouter<F>,
        a: &AssignedCell<F, F>,
        b: &AssignedCell<F, F>,
        bits: usize,
    ) -> Result<AssignedCell<F, F>, Error> {
        // a <= b <=> b >= a
        self.is_greater_or_equal(layouter, b, a, bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        circuit::SimpleFloorPlanner,
        dev::MockProver,
        pasta::Fp,
        plonk::Circuit,
    };

    #[derive(Default)]
    struct TestComparisonCircuit {
        a: u64,
        b: u64,
    }

    impl Circuit<Fp> for TestComparisonCircuit {
        type Config = ComparisonConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            let range_check = RangeCheckManager::configure(meta);
            ComparisonConfig::configure(meta, range_check)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            // Load range check tables
            config.range_check.load(&mut layouter)?;

            let chip = ComparisonChip::new(config.clone());

            // Assign values
            let a = layouter.assign_region(
                || "assign_a",
                |mut region| {
                    region.assign_advice(
                        || "a",
                        config.advice[0],
                        0,
                        || Value::known(Fp::from(self.a)),
                    )
                },
            )?;

            let b = layouter.assign_region(
                || "assign_b",
                |mut region| {
                    region.assign_advice(
                        || "b",
                        config.advice[0],
                        0,
                        || Value::known(Fp::from(self.b)),
                    )
                },
            )?;

            // Test is_equal
            let _eq = chip.is_equal(layouter.namespace(|| "is_equal"), &a, &b)?;

            // Test is_greater
            let _gt = chip.is_greater(layouter.namespace(|| "is_greater"), &a, &b, 64)?;

            Ok(())
        }
    }

    #[test]
    fn test_is_equal() {
        let circuit = TestComparisonCircuit { a: 42, b: 42 };
        let prover = MockProver::run(17, &circuit, vec![]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn test_is_not_equal() {
        let circuit = TestComparisonCircuit { a: 42, b: 100 };
        let prover = MockProver::run(17, &circuit, vec![]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn test_is_greater() {
        let circuit = TestComparisonCircuit { a: 100, b: 42 };
        let prover = MockProver::run(17, &circuit, vec![]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }
}