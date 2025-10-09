//! Automatic range check manager for mixed value sizes.
//!
//! This module provides a smart manager that automatically selects
//! the most efficient range check approach based on runtime value sizes.
//!
//! # Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::range_check_manager::RangeCheckManager;
//!
//! // In configure:
//! let manager = RangeCheckManager::configure(meta, value_col);
//!
//! // In synthesize:
//! manager.load(&mut layouter)?;
//!
//! // Automatically picks optimal range check!
//! manager.assign_auto(&mut layouter, || "small", Value::known(F::from(42)))?;      // Uses 8-bit
//! manager.assign_auto(&mut layouter, || "large", Value::known(F::from(1_000_000)))?; // Uses 32-bit
//! ```

use crate::{
    circuit::{AssignedCell, Layouter, Value},
    plonk::{Advice, Column, ConstraintSystem, Error},
};
use ff::PrimeField;

use super::{
    range_check_auto::RangeCheckConfig,
};

/// Smart range check manager that handles multiple range sizes automatically.
///
/// This manager maintains multiple range check configurations and automatically
/// selects the most efficient one based on the value being checked.
///
/// **Important**: Each range check uses its own advice column to avoid conflicts.
#[derive(Debug, Clone)]
pub struct RangeCheckManager {
    /// Advice columns for different bit sizes
    /// 8-bit column
    pub col_8bit: Column<Advice>,
    /// 16-bit column
    pub col_16bit: Column<Advice>,
    /// 32-bit column
    pub col_32bit: Column<Advice>,
    /// 64-bit column
    pub col_64bit: Column<Advice>,

    /// Range checks for different bit sizes
    /// Automatically includes: 8-bit, 16-bit, 32-bit, 64-bit
    range_8bit: RangeCheckConfig,
    range_16bit: RangeCheckConfig,
    range_32bit: RangeCheckConfig,
    range_64bit: RangeCheckConfig,
}

impl RangeCheckManager {
    /// Configure a new range check manager with all standard ranges.
    ///
    /// This creates range checks for: 8, 16, 32, and 64 bits.
    /// Each range check uses its own advice column to avoid lookup conflicts.
    ///
    /// # Arguments
    ///
    /// * `meta` - The constraint system
    ///
    /// # Example
    ///
    /// ```ignore
    /// let manager = RangeCheckManager::configure(meta);
    /// ```
    pub fn configure<F: PrimeField>(
        meta: &mut ConstraintSystem<F>,
    ) -> Self {
        // Create separate columns for each bit size to avoid lookup conflicts
        let col_8bit = meta.advice_column();
        let col_16bit = meta.advice_column();
        let col_32bit = meta.advice_column();
        let col_64bit = meta.advice_column();

        // Create range checks for common sizes
        // Each will automatically pick lookup or bit decomposition
        let range_8bit = RangeCheckConfig::configure(meta, col_8bit, 8);
        let range_16bit = RangeCheckConfig::configure(meta, col_16bit, 16);
        let range_32bit = RangeCheckConfig::configure(meta, col_32bit, 32);
        let range_64bit = RangeCheckConfig::configure(meta, col_64bit, 64);

        Self {
            col_8bit,
            col_16bit,
            col_32bit,
            col_64bit,
            range_8bit,
            range_16bit,
            range_32bit,
            range_64bit,
        }
    }

    /// Load all range tables.
    ///
    /// This must be called once during synthesis before any values are checked.
    ///
    /// # Example
    ///
    /// ```ignore
    /// manager.load(&mut layouter)?;
    /// ```
    pub fn load<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
    ) -> Result<(), Error> {
        self.range_8bit.load(layouter)?;
        self.range_16bit.load(layouter)?;
        self.range_32bit.load(layouter)?;
        self.range_64bit.load(layouter)?;
        Ok(())
    }

    /// Automatically select and use the most efficient range check.
    ///
    /// This analyzes the value and picks the smallest range check that can
    /// accommodate it, maximizing efficiency.
    ///
    /// # Arguments
    ///
    /// * `layouter` - The layouter
    /// * `annotation` - Description of the value
    /// * `value` - The value to range-check
    ///
    /// # Returns
    ///
    /// A tuple of (assigned_cell, bit_size) where bit_size is the selected range.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // Automatically uses 8-bit (fastest)
    /// let (cell, bits) = manager.assign_auto(
    ///     &mut layouter,
    ///     || "index",
    ///     Value::known(F::from(42)),
    /// )?;
    /// assert_eq!(bits, 8);
    ///
    /// // Automatically uses 32-bit
    /// let (cell, bits) = manager.assign_auto(
    ///     &mut layouter,
    ///     || "amount",
    ///     Value::known(F::from(1_000_000)),
    /// )?;
    /// assert_eq!(bits, 32);
    /// ```
    pub fn assign_auto<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String + Copy,
        value: Value<F>,
    ) -> Result<(AssignedCell<F, F>, usize), Error> {
        // Analyze the value to determine optimal range
        // We need to extract the actual bit size, defaulting to 64 if value is unknown
        let mut bits = 64; // Default to largest if unknown

        value.map(|v| {
            bits = Self::determine_bit_size(&v);
        });

        // Use the appropriate range check
        match bits {
            0..=8 => {
                let cell = self.range_8bit.assign(layouter, annotation, value)?;
                Ok((cell, 8))
            }
            9..=16 => {
                let cell = self.range_16bit.assign(layouter, annotation, value)?;
                Ok((cell, 16))
            }
            17..=32 => {
                let cell = self.range_32bit.assign(layouter, annotation, value)?;
                Ok((cell, 32))
            }
            _ => {
                let cell = self.range_64bit.assign(layouter, annotation, value)?;
                Ok((cell, 64))
            }
        }
    }

    /// Assign with explicit bit size selection.
    ///
    /// Use this when you want to enforce a specific range size
    /// regardless of the actual value.
    ///
    /// # Returns
    ///
    /// The assigned cell, which can be used for further constraints.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // Force 32-bit check even for small value
    /// let cell = manager.assign_with_bits(
    ///     &mut layouter,
    ///     || "value",
    ///     Value::known(F::from(100)),
    ///     32,
    /// )?;
    /// ```
    pub fn assign_with_bits<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String + Copy,
        value: Value<F>,
        bits: usize,
    ) -> Result<AssignedCell<F, F>, Error> {
        match bits {
            8 => self.range_8bit.assign(layouter, annotation, value),
            16 => self.range_16bit.assign(layouter, annotation, value),
            32 => self.range_32bit.assign(layouter, annotation, value),
            64 => self.range_64bit.assign(layouter, annotation, value),
            _ => Err(Error::Synthesis),
        }
    }

    /// Determine the minimum bit size needed for a value.
    fn determine_bit_size<F: PrimeField>(value: &F) -> usize {
        let bytes = value.to_repr();

        // Find the position of the highest non-zero byte
        let mut highest_byte_pos = None;
        for (i, byte) in bytes.as_ref().iter().enumerate().rev() {
            if *byte != 0 {
                highest_byte_pos = Some(i);
                break;
            }
        }

        let bits_needed = match highest_byte_pos {
            None => 0, // Value is zero
            Some(pos) => {
                let byte = bytes.as_ref()[pos];
                let bits_in_byte = 8 - byte.leading_zeros() as usize;
                pos * 8 + bits_in_byte
            }
        };

        // Round up to next supported size
        match bits_needed {
            0 => 8,              // Zero needs at least 8 bits
            1..=8 => 8,
            9..=16 => 16,
            17..=32 => 32,
            _ => 64,
        }
    }

    /// Get cost estimate for a value.
    ///
    /// Returns (table_rows, constraints) for the optimal range check.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let (rows, constraints) = manager.estimate_cost(Value::known(F::from(1_000_000)));
    /// println!("Will use {} table rows and {} constraints", rows, constraints);
    /// ```
    pub fn estimate_cost<F: PrimeField>(&self, value: Value<F>) -> (usize, usize) {
        let mut bits = 64;
        value.map(|v| {
            bits = Self::determine_bit_size(&v);
        });

        match bits {
            8 => (256, 1),           // 8-bit lookup: 256 rows, 1 lookup
            16 => (65_536, 1),       // 16-bit lookup: 65K rows, 1 lookup
            32 => (2, 33),           // 32-bit decomp: 2 rows, 33 constraints
            64 => (2, 65),           // 64-bit decomp: 2 rows, 65 constraints
            _ => (2, 65),
        }
    }

    /// Returns statistics about configured ranges.
    pub fn stats(&self) -> ManagerStats {
        ManagerStats {
            num_ranges: 4,
            supported_bits: vec![8, 16, 32, 64],
            total_table_rows: 256 + 65_536 + 2 + 2, // Sum of all tables
        }
    }
}

/// Statistics about the range check manager configuration.
#[derive(Debug, Clone)]
pub struct ManagerStats {
    /// Number of range configurations
    pub num_ranges: usize,
    /// Supported bit sizes
    pub supported_bits: Vec<usize>,
    /// Total rows across all lookup tables
    pub total_table_rows: usize,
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
        small: u64,
        medium: u64,
        large: u64,
    }

    impl Circuit<Fp> for TestCircuit {
        type Config = RangeCheckManager;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
            RangeCheckManager::configure(meta)
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fp>,
        ) -> Result<(), Error> {
            config.load(&mut layouter)?;

            // Automatically picks optimal range for each value
            let (_cell_small, bits_small) = config.assign_auto(
                &mut layouter,
                || "small".to_string(),
                Value::known(Fp::from(self.small)),
            )?;

            let (_cell_medium, bits_medium) = config.assign_auto(
                &mut layouter,
                || "medium".to_string(),
                Value::known(Fp::from(self.medium)),
            )?;

            let (_cell_large, bits_large) = config.assign_auto(
                &mut layouter,
                || "large".to_string(),
                Value::known(Fp::from(self.large)),
            )?;

            // Verify correct bit sizes were chosen
            assert_eq!(bits_small, 8);   // 42 fits in 8 bits
            assert_eq!(bits_medium, 16); // 1000 fits in 16 bits
            assert_eq!(bits_large, 32);  // 1M needs 32 bits

            Ok(())
        }
    }

    #[test]
    fn test_auto_selection() {
        let circuit = TestCircuit {
            small: 42,
            medium: 1_000,
            large: 1_000_000,
        };

        // Need k=17 for 16-bit table (65K rows)
        let prover = MockProver::run(17, &circuit, vec![]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn test_determine_bit_size() {
        assert_eq!(RangeCheckManager::determine_bit_size(&Fp::from(0u64)), 8);
        assert_eq!(RangeCheckManager::determine_bit_size(&Fp::from(42u64)), 8);
        assert_eq!(RangeCheckManager::determine_bit_size(&Fp::from(255u64)), 8);
        assert_eq!(RangeCheckManager::determine_bit_size(&Fp::from(256u64)), 16);
        assert_eq!(RangeCheckManager::determine_bit_size(&Fp::from(65_535u64)), 16);
        assert_eq!(RangeCheckManager::determine_bit_size(&Fp::from(65_536u64)), 32);
        assert_eq!(RangeCheckManager::determine_bit_size(&Fp::from(1_000_000u64)), 32);
        assert_eq!(RangeCheckManager::determine_bit_size(&Fp::from(1_000_000_000u64)), 32);
    }

    #[test]
    fn test_cost_estimation() {
        use crate::pasta::Fp;

        let meta = &mut ConstraintSystem::<Fp>::default();
        let manager = RangeCheckManager::configure(meta);

        // Small value: uses 8-bit lookup
        let (rows, constraints) = manager.estimate_cost(Value::known(Fp::from(42u64)));
        assert_eq!(rows, 256);
        assert_eq!(constraints, 1);

        // Large value: uses 32-bit decomposition
        let (rows, constraints) = manager.estimate_cost(Value::known(Fp::from(1_000_000u64)));
        assert_eq!(rows, 2);
        assert_eq!(constraints, 33);
    }

    #[test]
    fn test_explicit_bit_size() {
        #[derive(Default)]
        struct ExplicitCircuit {
            value: u64,
        }

        impl Circuit<Fp> for ExplicitCircuit {
            type Config = RangeCheckManager;
            type FloorPlanner = SimpleFloorPlanner;

            fn without_witnesses(&self) -> Self {
                Self::default()
            }

            fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
                RangeCheckManager::configure(meta)
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fp>,
            ) -> Result<(), Error> {
                config.load(&mut layouter)?;

                // Force 32-bit check for small value (returns AssignedCell now)
                let _cell = config.assign_with_bits(
                    &mut layouter,
                    || "value".to_string(),
                    Value::known(Fp::from(self.value)),
                    32,
                )?;

                Ok(())
            }
        }

        let circuit = ExplicitCircuit { value: 42 };
        let prover = MockProver::run(17, &circuit, vec![]).unwrap();
        assert_eq!(prover.verify(), Ok(()));
    }

    #[test]
    fn test_stats() {
        use crate::pasta::Fp;

        let meta = &mut ConstraintSystem::<Fp>::default();
        let manager = RangeCheckManager::configure(meta);

        let stats = manager.stats();
        assert_eq!(stats.num_ranges, 4);
        assert_eq!(stats.supported_bits, vec![8, 16, 32, 64]);
        assert_eq!(stats.total_table_rows, 256 + 65_536 + 2 + 2);
    }

    #[test]
    fn test_unsupported_bit_size() {
        #[derive(Default)]
        struct UnsupportedCircuit {}

        impl Circuit<Fp> for UnsupportedCircuit {
            type Config = RangeCheckManager;
            type FloorPlanner = SimpleFloorPlanner;

            fn without_witnesses(&self) -> Self {
                Self::default()
            }

            fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
                RangeCheckManager::configure(meta)
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fp>,
            ) -> Result<(), Error> {
                config.load(&mut layouter)?;

                // Try to use unsupported bit size (should return error, not panic)
                let _cell = config.assign_with_bits(
                    &mut layouter,
                    || "value".to_string(),
                    Value::known(Fp::from(42u64)),
                    24,  // Unsupported bit size
                )?;

                Ok(())
            }
        }

        let circuit = UnsupportedCircuit {};
        let result = MockProver::run(17, &circuit, vec![]);

        // Should get an error during synthesis
        assert!(result.is_err());
    }
}
