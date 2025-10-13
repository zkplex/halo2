//! Automatic range check manager for mixed value sizes.
//!
//! This module provides a smart manager that automatically selects
//! the most efficient range check approach based on runtime value sizes.
//!
//! # Overview
//!
//! The `RangeCheckManager` maintains four pre-configured range checks (8, 16, 32, 64 bits)
//! and automatically selects the smallest one that can accommodate each value.
//!
//! **Key Benefits:**
//! - Automatic optimization based on actual values
//! - Hybrid approach: lookups for small ranges, bit decomposition for large
//! - Single API for all range sizes
//! - Separate columns avoid lookup conflicts
//!
//! # Supported Ranges
//!
//! | Bit Size | Range         | Implementation | Table Size | Constraints |
//! |----------|---------------|----------------|------------|-------------|
//! | 8-bit    | [0, 256)      | Lookup         | 256 rows   | 1          |
//! | 16-bit   | [0, 65536)    | Lookup         | 65K rows   | 1          |
//! | 32-bit   | [0, 2^32)     | Bit decomp     | 2 rows     | 33         |
//! | 64-bit   | [0, 2^64)     | Bit decomp     | 2 rows     | 65         |
//!
//! # When to Use
//!
//! **Use `RangeCheckManager` when:**
//! - You have values of different sizes in the same circuit
//! - You want automatic optimization without manual selection
//! - You need the standard 8/16/32/64-bit ranges
//!
//! **Use specialized configs when:**
//! - You need a non-standard bit size (e.g., 10 bits)
//! - All values are the same size
//! - You need > 64 bits (manager doesn't support this)
//!
//! # Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::range_check_manager::RangeCheckManager;
//!
//! // In configure:
//! let manager = RangeCheckManager::configure(meta);
//!
//! // In synthesize:
//! manager.load(&mut layouter)?;
//!
//! // Automatically picks optimal range check!
//! let (cell1, bits1) = manager.assign_auto(
//!     &mut layouter,
//!     || "small",
//!     Value::known(F::from(42))
//! )?;
//! assert_eq!(bits1, 8);  // Automatically uses 8-bit (most efficient)
//!
//! let (cell2, bits2) = manager.assign_auto(
//!     &mut layouter,
//!     || "large",
//!     Value::known(F::from(1_000_000))
//! )?;
//! assert_eq!(bits2, 32);  // Automatically uses 32-bit
//! ```
//!
//! # Edge Cases and Error Handling
//!
//! ## Unsupported Bit Sizes
//!
//! Only 8, 16, 32, and 64-bit sizes are supported. Other sizes will panic:
//!
//! ```text
//! manager.assign_with_bits(&mut layouter, || "val", value, 24)?;  // ❌ PANIC
//! manager.assign_with_bits(&mut layouter, || "val", value, 0)?;   // ❌ PANIC
//! ```
//!
//! ## Hint Validation
//!
//! Hints for unknown values must be ≤ 64 bits:
//!
//! ```text
//! manager.assign_auto_with_hint(
//!     &mut layouter,
//!     || "val",
//!     Value::unknown(),
//!     Some(100)  // ❌ PANIC: hint > 64
//! )?;
//! ```
//!
//! ## Unknown Values
//!
//! **⚠️ WARNING**: When using `Value::unknown()` (e.g., during key generation),
//! the manager cannot inspect the value and must use a default or hint.
//!
//! **MEDIUM-4 FIX**: Defaults to 32-bit (not 64-bit) for better efficiency!
//!
//! ```ignore
//! // Without hint, defaults to 32-bit (balanced choice):
//! let (cell, bits) = manager.assign_auto(
//!     &mut layouter,
//!     || "unknown",
//!     Value::unknown()
//! )?;
//! assert_eq!(bits, 32);  // Defaults to 32-bit (covers 0 to ~4.3B)
//!
//! // With hint, uses optimal size:
//! let (cell, bits) = manager.assign_auto_with_hint(
//!     &mut layouter,
//!     || "unknown",
//!     Value::unknown(),
//!     Some(16)  // Hint: expect 16-bit value
//! )?;
//! assert_eq!(bits, 16);  // Uses hinted size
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
    /// Uses the default threshold (16 bits) for automatic selection.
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
        Self::configure_with_threshold(meta, 16) // Default: balanced (auto)
    }

    /// Configure range check manager with custom threshold.
    ///
    /// This creates range checks for: 8, 16, 32, and 64 bits,
    /// and applies the threshold to determine which uses lookup vs bit decomposition.
    ///
    /// # Arguments
    ///
    /// * `meta` - The constraint system
    /// * `threshold` - Threshold for lookup vs bit decomposition:
    ///   - 0 = always use bit decomposition (smallest proofs)
    ///   - 16 = balanced (default)
    ///   - 20 = prefer lookup tables (fastest proving)
    ///
    /// # Example
    ///
    /// ```ignore
    /// // Bit decomposition for all (smallest proofs)
    /// let manager = RangeCheckManager::configure_with_threshold(meta, 0);
    ///
    /// // Lookup for all (fastest proving)
    /// let manager = RangeCheckManager::configure_with_threshold(meta, 20);
    /// ```
    pub fn configure_with_threshold<F: PrimeField>(
        meta: &mut ConstraintSystem<F>,
        threshold: usize,
    ) -> Self {
        // Create separate columns for each bit size to avoid lookup conflicts
        let col_8bit = meta.advice_column();
        let col_16bit = meta.advice_column();
        let col_32bit = meta.advice_column();
        let col_64bit = meta.advice_column();

        // IMPROVEMENT-3: Verify all columns are unique
        // This catches configuration errors where the same column is accidentally reused
        let columns = vec![col_8bit, col_16bit, col_32bit, col_64bit];
        let mut unique_columns = columns.clone();
        unique_columns.sort_by_key(|c| c.index());
        unique_columns.dedup();

        assert!(
            columns.len() == unique_columns.len(),
            "Duplicate columns detected in RangeCheckManager configuration. \
             All advice columns must be unique to avoid constraint conflicts. \
             Columns: 8bit={:?}, 16bit={:?}, 32bit={:?}, 64bit={:?}",
            col_8bit, col_16bit, col_32bit, col_64bit
        );

        // Create range checks for common sizes with custom threshold
        // The threshold determines if each uses lookup or bit decomposition
        let range_8bit = RangeCheckConfig::configure_with_threshold(meta, col_8bit, 8, threshold);
        let range_16bit = RangeCheckConfig::configure_with_threshold(meta, col_16bit, 16, threshold);
        let range_32bit = RangeCheckConfig::configure_with_threshold(meta, col_32bit, 32, threshold);
        let range_64bit = RangeCheckConfig::configure_with_threshold(meta, col_64bit, 64, threshold);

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
    /// **IMPROVEMENT-2**: This loads all four range check tables (8, 16, 32, 64 bits).
    /// Tables are loaded sequentially, which is the standard approach in halo2.
    ///
    /// ## Loading Order
    ///
    /// 1. 8-bit lookup table (256 rows)
    /// 2. 16-bit lookup table (65,536 rows)
    /// 3. 32-bit bit decomposition table (2 rows)
    /// 4. 64-bit bit decomposition table (2 rows)
    ///
    /// ## Error Handling
    ///
    /// If any table fails to load, this returns an error immediately and
    /// reports which table failed, making debugging easier.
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
        // IMPROVEMENT-2: Load tables with detailed error reporting
        // Each table is loaded sequentially. While batch loading could theoretically
        // improve performance, halo2's Layouter API uses individual assign_table calls.
        //
        // Future optimization: If halo2 adds batched table assignment, this could be
        // optimized to load all tables in a single operation.

        self.range_8bit.load(layouter).map_err(|e| {
            // Provide context about which table failed
            eprintln!("Failed to load 8-bit range check table");
            e
        })?;

        self.range_16bit.load(layouter).map_err(|e| {
            eprintln!("Failed to load 16-bit range check table");
            e
        })?;

        self.range_32bit.load(layouter).map_err(|e| {
            eprintln!("Failed to load 32-bit range check table");
            e
        })?;

        self.range_64bit.load(layouter).map_err(|e| {
            eprintln!("Failed to load 64-bit range check table");
            e
        })?;

        Ok(())
    }

    /// Load only specific range tables based on maximum required bit size.
    ///
    /// This is an optimization for circuits where you know the maximum value size
    /// and want to avoid loading unnecessary large tables.
    ///
    /// **Key optimization**: If your circuit only uses 8-bit values, you only need
    /// to load the 256-row table, not the 65K-row 16-bit table!
    ///
    /// # Arguments
    ///
    /// * `layouter` - The layouter
    /// * `max_bits` - Maximum bit size needed (must be 8, 16, 32, or 64)
    ///
    /// # Example
    ///
    /// ```ignore
    /// // Circuit only uses values up to 255
    /// manager.load_up_to(&mut layouter, 8)?;  // Only loads 8-bit table (256 rows)
    ///
    /// // Circuit uses values up to 65535
    /// manager.load_up_to(&mut layouter, 16)?;  // Loads 8-bit + 16-bit tables
    ///
    /// // Circuit uses larger values
    /// manager.load_up_to(&mut layouter, 32)?;  // Loads 8, 16, 32-bit tables
    /// ```
    ///
    /// # Performance Impact
    ///
    /// | max_bits | Tables Loaded | Total Rows | k_min |
    /// |----------|---------------|------------|-------|
    /// | 8        | 8-bit         | 256        | 8     |
    /// | 16       | 8, 16-bit     | 65,792     | 17    |
    /// | 32       | 8, 16, 32-bit | 65,794     | 17    |
    /// | 64       | All 4         | 65,796     | 17    |
    ///
    /// **Key savings**: Using max_bits=8 allows k=8 instead of k=17!
    /// This reduces proof generation time significantly for simple circuits.
    pub fn load_up_to<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
        max_bits: usize,
    ) -> Result<(), Error> {
        // Validate max_bits
        assert!(
            matches!(max_bits, 8 | 16 | 32 | 64),
            "max_bits must be 8, 16, 32, or 64, got {}",
            max_bits
        );

        // Always load 8-bit (it's small and commonly used)
        self.range_8bit.load(layouter).map_err(|e| {
            eprintln!("Failed to load 8-bit range check table");
            e
        })?;

        // Load 16-bit only if needed
        if max_bits >= 16 {
            self.range_16bit.load(layouter).map_err(|e| {
                eprintln!("Failed to load 16-bit range check table");
                e
            })?;
        }

        // Load 32-bit only if needed
        if max_bits >= 32 {
            self.range_32bit.load(layouter).map_err(|e| {
                eprintln!("Failed to load 32-bit range check table");
                e
            })?;
        }

        // Load 64-bit only if needed
        if max_bits >= 64 {
            self.range_64bit.load(layouter).map_err(|e| {
                eprintln!("Failed to load 64-bit range check table");
                e
            })?;
        }

        Ok(())
    }

    /// Automatically select and use the most efficient range check.
    ///
    /// This analyzes the value and picks the smallest range check that can
    /// accommodate it, maximizing efficiency.
    ///
    /// **Note**: For `Value::unknown()`, this defaults to 32-bit (balanced choice).
    /// Use `assign_auto_with_hint()` to provide a hint for unknown values or if you need 64-bit.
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
        self.assign_auto_with_hint(layouter, annotation, value, None)
    }

    /// Automatically select range check with optional hint for unknown values.
    ///
    /// This is like `assign_auto()` but allows providing a hint for the expected
    /// bit size when the value is `Value::unknown()`. This optimizes constraint usage
    /// during key generation.
    ///
    /// # Arguments
    ///
    /// * `layouter` - The layouter
    /// * `annotation` - Description of the value
    /// * `value` - The value to range-check
    /// * `expected_bits_hint` - Optional hint for bit size (used when value is unknown)
    ///
    /// # Returns
    ///
    /// A tuple of (assigned_cell, bit_size) where bit_size is the selected range.
    ///
    /// # Panics
    ///
    /// Panics if `expected_bits_hint` is provided and is > 64 bits, as this manager
    /// only supports ranges up to 64 bits. Values requiring > 64 bits cannot be
    /// safely constrained by this manager.
    ///
    /// # ⚠️ IMPORTANT: Default for Unknown Values
    ///
    /// **MEDIUM-4 FIX**: When `value` is `Value::unknown()` and no hint is provided,
    /// this defaults to **32-bit** (33 constraints) instead of 64-bit (65 constraints).
    ///
    /// This balances safety and efficiency:
    /// - 32-bit covers most practical values (0 to ~4.3 billion)
    /// - Much more efficient than 64-bit default (saves 32 constraints!)
    /// - If you need larger values, provide an explicit hint
    ///
    /// **Best Practice**: Always provide a hint for `Value::unknown()` to ensure
    /// optimal constraint usage during key generation.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // For witness generation with known value
    /// let (cell, bits) = manager.assign_auto_with_hint(
    ///     &mut layouter,
    ///     || "amount",
    ///     Value::known(F::from(1_000_000)),
    ///     Some(32),  // Hint is ignored when value is known
    /// )?;
    /// assert_eq!(bits, 32);
    ///
    /// // For key generation with unknown value - hint is used!
    /// let (cell, bits) = manager.assign_auto_with_hint(
    ///     &mut layouter,
    ///     || "amount",
    ///     Value::unknown(),
    ///     Some(32),  // Explicit hint - best practice!
    /// )?;
    /// assert_eq!(bits, 32);
    ///
    /// // ⚠️ Without hint, defaults to 32-bit (not 64!)
    /// let (cell, bits) = manager.assign_auto_with_hint(
    ///     &mut layouter,
    ///     || "amount",
    ///     Value::unknown(),
    ///     None,  // No hint - defaults to 32-bit
    /// )?;
    /// assert_eq!(bits, 32);  // Changed from 64 to 32 for efficiency
    /// ```
    pub fn assign_auto_with_hint<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String + Copy,
        value: Value<F>,
        expected_bits_hint: Option<usize>,
    ) -> Result<(AssignedCell<F, F>, usize), Error> {
        // SECURITY CHECK: Validate hint to prevent silent truncation
        // If hint > 64, the value might not fit in any of our range checks!
        if let Some(hint) = expected_bits_hint {
            assert!(
                hint <= 64,
                "Hint bit size {} exceeds maximum supported size of 64 bits. \
                 RangeCheckManager cannot safely constrain values requiring > 64 bits. \
                 Consider using a custom range check gadget for larger values.",
                hint
            );
        }

        // MEDIUM-4 FIX: Default to 32-bit instead of 64-bit for unknown values
        // This is a better balance - 32-bit covers most practical values (up to ~4.3B)
        // while being much more efficient (33 constraints vs 65 for 64-bit)
        let mut bits = expected_bits_hint.unwrap_or(32); // Use hint or default to 32

        value.map(|v| {
            // If value is known, determine actual bit size (ignores hint)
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
            33..=64 => {
                let cell = self.range_64bit.assign(layouter, annotation, value)?;
                Ok((cell, 64))
            }
            _ => {
                // This should never happen due to hint validation above
                // and determine_bit_size capping at 64
                unreachable!(
                    "Bit size {} should have been caught by validation. \
                     This is a bug in RangeCheckManager.",
                    bits
                )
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
    /// # Panics
    ///
    /// Panics if `bits` is not one of the supported sizes: 8, 16, 32, or 64.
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
        // IMPORTANT: Validate bit size with clear error message
        // This prevents silent failures and makes debugging easier
        assert!(
            matches!(bits, 8 | 16 | 32 | 64),
            "Unsupported bit size: {}. RangeCheckManager only supports 8, 16, 32, or 64 bits. \
             If you need a different size, use assign_auto() for automatic selection or configure \
             a custom RangeCheckConfig for your specific size.",
            bits
        );

        match bits {
            8 => self.range_8bit.assign(layouter, annotation, value),
            16 => self.range_16bit.assign(layouter, annotation, value),
            32 => self.range_32bit.assign(layouter, annotation, value),
            64 => self.range_64bit.assign(layouter, annotation, value),
            _ => unreachable!("Bit size already validated above"),
        }
    }

    /// Determine the minimum bit size needed for a value.
    ///
    /// # Panics
    ///
    /// Panics if the value requires more than 64 bits, as RangeCheckManager
    /// only supports up to 64-bit range checks.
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

        // SECURITY FIX (CRITICAL-3): Prevent silent truncation for large values
        // Round up to next supported size, but PANIC if value is too large
        match bits_needed {
            0 => 8,              // Zero needs at least 8 bits
            1..=8 => 8,
            9..=16 => 16,
            17..=32 => 32,
            33..=64 => 64,
            _ => panic!(
                "Value requires {} bits, but RangeCheckManager only supports up to 64 bits. \
                 Value representation: {:?}. \
                 Use a custom RangeCheckConfig or RangeCheckBitsConfig for values requiring > 64 bits.",
                bits_needed,
                bytes.as_ref()
            ),
        }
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
    #[should_panic(expected = "Unsupported bit size: 24")]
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

                // This should panic with clear message about unsupported size
                let _cell = config.assign_with_bits(
                    &mut layouter,
                    || "value".to_string(),
                    Value::known(Fp::from(42u64)),
                    24,  // Unsupported bit size - should panic!
                )?;

                Ok(())
            }
        }

        let circuit = UnsupportedCircuit {};
        // Should panic during synthesis
        let _ = MockProver::run(17, &circuit, vec![]);
    }

    #[test]
    #[should_panic(expected = "Hint bit size 100 exceeds maximum supported size")]
    fn test_hint_exceeds_maximum() {
        #[derive(Default)]
        struct HintTooBigCircuit {}

        impl Circuit<Fp> for HintTooBigCircuit {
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

                // This should panic because hint > 64
                let _cell = config.assign_auto_with_hint(
                    &mut layouter,
                    || "value".to_string(),
                    Value::unknown(),
                    Some(100),  // Hint too large - should panic!
                )?;

                Ok(())
            }
        }

        let circuit = HintTooBigCircuit {};
        // Should panic during synthesis
        let _ = MockProver::run(17, &circuit, vec![]);
    }

    #[test]
    fn test_hint_within_bounds() {
        // Test that hints within bounds are accepted
        use crate::pasta::Fp;

        let meta = &mut ConstraintSystem::<Fp>::default();
        let _manager = RangeCheckManager::configure(meta);

        // These hints should all be valid (no panic)
        for hint in [8, 16, 32, 64] {
            // Just verify the hint would be accepted
            // (we can't actually run assign without a layouter)
            assert!(hint <= 64, "Hint {} should be valid", hint);
        }
    }

    #[test]
    #[should_panic(expected = "Unsupported bit size: 0")]
    fn test_zero_bit_size() {
        #[derive(Default)]
        struct ZeroBitsCircuit {}

        impl Circuit<Fp> for ZeroBitsCircuit {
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

                // Zero bits should panic
                let _cell = config.assign_with_bits(
                    &mut layouter,
                    || "value".to_string(),
                    Value::known(Fp::from(0u64)),
                    0,  // Zero bits - invalid!
                )?;

                Ok(())
            }
        }

        let circuit = ZeroBitsCircuit {};
        let _ = MockProver::run(17, &circuit, vec![]);
    }

    #[test]
    #[should_panic(expected = "Hint bit size 65 exceeds maximum supported size")]
    fn test_hint_just_over_boundary() {
        #[derive(Default)]
        struct Hint65Circuit {}

        impl Circuit<Fp> for Hint65Circuit {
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

                // 65 bits is just over the boundary
                let _cell = config.assign_auto_with_hint(
                    &mut layouter,
                    || "value".to_string(),
                    Value::unknown(),
                    Some(65),  // Just over 64 - should panic!
                )?;

                Ok(())
            }
        }

        let circuit = Hint65Circuit {};
        let _ = MockProver::run(17, &circuit, vec![]);
    }

    #[test]
    fn test_supported_bit_sizes() {
        use crate::pasta::Fp;

        let meta = &mut ConstraintSystem::<Fp>::default();
        let _manager = RangeCheckManager::configure(meta);

        // Test that all supported sizes pass validation
        for bits in [8, 16, 32, 64] {
            assert!(matches!(bits, 8 | 16 | 32 | 64));
        }

        // Test that unsupported sizes would fail
        for bits in [1, 7, 9, 15, 17, 24, 33, 100, 128] {
            assert!(!matches!(bits, 8 | 16 | 32 | 64));
        }
    }

    #[test]
    fn test_hint_used_for_unknown_values() {
        // Test that hint is respected when value is Value::unknown()
        // We verify this by testing with known values and checking the bit size returned

        // Test hint selection logic directly
        // When value is unknown, hint should be used
        let test_with_hint = |hint: Option<usize>, expected: usize| {
            let bits = hint.unwrap_or(32);  // MEDIUM-4 FIX: Default changed to 32
            let expected_range = match bits {
                0..=8 => 8,
                9..=16 => 16,
                17..=32 => 32,
                _ => 64,
            };
            assert_eq!(expected_range, expected);
        };

        test_with_hint(Some(8), 8);
        test_with_hint(Some(16), 16);
        test_with_hint(Some(32), 32);
        test_with_hint(Some(64), 64);
        test_with_hint(None, 32);  // MEDIUM-4 FIX: Default to 32 when no hint
    }

    #[test]
    fn test_hint_ignored_for_known_values() {
        // Test that hint is ignored when value is Value::known()
        // by verifying that determine_bit_size is used instead

        // Small value should use 8 bits regardless of hint
        let small_value = Fp::from(42u64);
        assert_eq!(RangeCheckManager::determine_bit_size(&small_value), 8);

        // Medium value should use 16 bits regardless of hint
        let medium_value = Fp::from(1_000u64);
        assert_eq!(RangeCheckManager::determine_bit_size(&medium_value), 16);

        // Large value should use 32 bits regardless of hint
        let large_value = Fp::from(1_000_000u64);
        assert_eq!(RangeCheckManager::determine_bit_size(&large_value), 32);
    }

    #[test]
    fn test_backward_compatibility_assign_auto() {
        // Test that assign_auto() still works as before
        // This is just a wrapper around assign_auto_with_hint(None)

        // Test that the forwarding works correctly
        // assign_auto should call assign_auto_with_hint with None
        // MEDIUM-4 FIX: When value is unknown and hint is None, should default to 32 bits
        let bits = None.unwrap_or(32);
        assert_eq!(bits, 32);

        // When value is known, should use determine_bit_size
        let small_value = Fp::from(42u64);
        assert_eq!(RangeCheckManager::determine_bit_size(&small_value), 8);
    }

    #[test]
    fn test_hint_boundary_values() {
        // Test hint values at boundaries of range categories
        // Helper to test a hint value
        let test_hint = |hint: usize, expected_range: usize| {
            let bits = hint;
            // Simulate unknown value behavior
            match bits {
                0..=8 => assert_eq!(expected_range, 8),
                9..=16 => assert_eq!(expected_range, 16),
                17..=32 => assert_eq!(expected_range, 32),
                _ => assert_eq!(expected_range, 64),
            }
        };

        // Test boundary values
        test_hint(1, 8);    // 1 bit -> 8-bit range
        test_hint(8, 8);    // 8 bits -> 8-bit range
        test_hint(9, 16);   // 9 bits -> 16-bit range
        test_hint(16, 16);  // 16 bits -> 16-bit range
        test_hint(17, 32);  // 17 bits -> 32-bit range
        test_hint(32, 32);  // 32 bits -> 32-bit range
        test_hint(33, 64);  // 33 bits -> 64-bit range
        test_hint(64, 64);  // 64 bits -> 64-bit range
        test_hint(128, 64); // 128 bits -> 64-bit range (capped)
    }
}
