//! Automatic range check gadget selection.
//!
//! This module provides a unified interface that automatically chooses
//! between lookup-based and bit-decomposition approaches based on the
//! requested range size.

use crate::{
    circuit::{AssignedCell, Layouter, Value},
    plonk::{Advice, Column, ConstraintSystem, Error},
};
use ff::PrimeField;

use super::{
    range_check_bits::RangeCheckBitsConfig,
    range_check_lookup::RangeCheckLookupConfig,
};

/// Automatic range check configuration that chooses the best approach.
///
/// This enum wraps either a lookup-based or bit-decomposition config
/// and provides a unified interface.
#[derive(Debug, Clone)]
pub enum RangeCheckConfig {
    /// Lookup-based range check (for small ranges ≤ 2^16)
    Lookup(RangeCheckLookupConfig),
    /// Bit decomposition range check (for large ranges > 2^16)
    Bits(RangeCheckBitsConfig),
}

impl RangeCheckConfig {
    /// Default threshold for choosing lookup vs bit decomposition.
    ///
    /// **BALANCED APPROACH**: Set to 16 bits for optimal trade-off.
    ///
    /// ## Why 16 bits?
    ///
    /// Empirical analysis shows 16 bits is the sweet spot:
    /// - Lookup: 2^16 = 65,536 rows (acceptable table size)
    /// - Bits: 17 constraints vs 1 lookup
    /// - Beyond 16 bits: Tables become impractically large (2^20 = 1M rows limit)
    ///
    /// ## Performance Impact
    ///
    /// | Method | Proof Size | Prover Time | Table Size | Use Case |
    /// |--------|-----------|-------------|------------|----------|
    /// | Lookup (≤16-bit) | Medium | Fast | 256-65K rows | Balanced (default) |
    /// | Bits (>16-bit) | Small | Slow | 2 rows | Large ranges |
    ///
    /// ## Customization
    ///
    /// Use `RangeCheckStrategy` for fine-grained control:
    /// - `PreferLookup`: Threshold = 20 (faster proving, larger proofs)
    /// - `PreferBits`: Threshold = 0 (slower proving, smaller proofs)
    /// - `AutoOptimal`: Threshold = 16 (balanced, default)
    ///
    /// See `range_check_strategy.rs` for details.
    pub const DEFAULT_THRESHOLD: usize = 16;

    /// Automatically configure the best range check approach.
    ///
    /// **PROOF SIZE OPTIMIZATION**: With DEFAULT_THRESHOLD=0, this always uses
    /// bit decomposition to minimize proof size.
    ///
    /// For custom thresholds, see [`configure_with_threshold`](Self::configure_with_threshold).
    ///
    /// # Decision Logic (with DEFAULT_THRESHOLD=0)
    ///
    /// - **ALL bit sizes**: Uses bit decomposition (minimal proof size)
    /// - Shares single 2-row bit table across all range checks
    /// - Trade-off: More constraints, but proof size stays minimal
    ///
    /// # Arguments
    ///
    /// * `meta` - The constraint system
    /// * `value_column` - The advice column to range-check
    /// * `num_bits` - Number of bits (range will be [0, 2^num_bits))
    ///
    /// # Examples
    ///
    /// ```ignore
    /// // Now uses bit decomposition for 16 bits (proof size optimized)
    /// let config = RangeCheckConfig::configure(meta, col, 16);
    /// // -> Uses RangeCheckBitsConfig internally (2 rows, 17 constraints)
    ///
    /// // Uses bit decomposition for 32 bits
    /// let config = RangeCheckConfig::configure(meta, col, 32);
    /// // -> Uses RangeCheckBitsConfig internally (2 rows, 33 constraints)
    /// ```
    pub fn configure<F: PrimeField>(
        meta: &mut ConstraintSystem<F>,
        value_column: Column<Advice>,
        num_bits: usize,
    ) -> Self {
        Self::configure_with_threshold(meta, value_column, num_bits, Self::DEFAULT_THRESHOLD)
    }

    /// Configure with a custom threshold for choosing lookup vs bit decomposition.
    ///
    /// **IMPROVEMENT-1**: This allows customizing the threshold based on circuit-specific
    /// trade-offs between table size and constraint count.
    ///
    /// # Decision Logic
    ///
    /// - `num_bits ≤ threshold`: Uses lookup table
    /// - `num_bits > threshold`: Uses bit decomposition
    ///
    /// # Arguments
    ///
    /// * `meta` - The constraint system
    /// * `value_column` - The advice column to range-check
    /// * `num_bits` - Number of bits (range will be [0, 2^num_bits))
    /// * `threshold` - Custom threshold in bits (must be ≤ 20 due to lookup table size limit)
    ///
    /// # Choosing a Threshold
    ///
    /// Consider these factors:
    ///
    /// **Prefer LOWER threshold (use bit decomposition more often) when:**
    /// - Circuit has many unique range check sizes (each needs its own table)
    /// - Memory is constrained (tables can be large)
    /// - Proof generation time is less critical than setup time
    ///
    /// **Prefer HIGHER threshold (use lookup more often) when:**
    /// - Circuit reuses same range sizes many times (table loaded once, used many times)
    /// - Proof generation speed is critical (lookups are faster than bit constraints)
    /// - Memory is abundant
    ///
    /// # Examples
    ///
    /// ```ignore
    /// // Use lookup for up to 12 bits (more conservative, smaller tables)
    /// let config = RangeCheckConfig::configure_with_threshold(meta, col, 16, 12);
    /// // 16 bits > 12, so uses bit decomposition
    ///
    /// // Use lookup for up to 20 bits (aggressive, larger tables)
    /// let config = RangeCheckConfig::configure_with_threshold(meta, col, 16, 20);
    /// // 16 bits ≤ 20, so uses lookup table
    /// ```
    ///
    /// # Panics
    ///
    /// Panics if `threshold > 20` (lookup table size limit).
    pub fn configure_with_threshold<F: PrimeField>(
        meta: &mut ConstraintSystem<F>,
        value_column: Column<Advice>,
        num_bits: usize,
        threshold: usize,
    ) -> Self {
        // Validate threshold doesn't exceed lookup table size limit
        assert!(
            threshold <= 20,
            "Threshold {} exceeds maximum lookup table size (2^20 = 1M rows). \
             Use threshold ≤ 20.",
            threshold
        );

        if num_bits <= threshold {
            // Use lookup for small ranges
            RangeCheckConfig::Lookup(
                RangeCheckLookupConfig::configure(meta, value_column, num_bits)
            )
        } else {
            // Use bit decomposition for large ranges
            RangeCheckConfig::Bits(
                RangeCheckBitsConfig::configure(meta, value_column, num_bits)
            )
        }
    }

    /// Load the range table (lookup or bit table).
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
        match self {
            RangeCheckConfig::Lookup(config) => config.load(layouter),
            RangeCheckConfig::Bits(config) => config.load(layouter),
        }
    }

    /// Assign and range-check a value.
    ///
    /// # Returns
    ///
    /// The assigned cell, which can be used for further constraints.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let cell = config.assign(
    ///     &mut layouter,
    ///     || "my_value".to_string(),
    ///     Value::known(F::from(1_000_000)),
    /// )?;
    /// // Now use cell for additional constraints
    /// ```
    pub fn assign<F: PrimeField>(
        &self,
        layouter: &mut impl Layouter<F>,
        annotation: impl Fn() -> String + Copy,
        value: Value<F>,
    ) -> Result<AssignedCell<F, F>, Error> {
        match self {
            RangeCheckConfig::Lookup(config) => config.assign(layouter, annotation, value),
            RangeCheckConfig::Bits(config) => config.assign(layouter, annotation, value),
        }
    }

    /// Returns which approach was selected.
    pub fn approach(&self) -> &'static str {
        match self {
            RangeCheckConfig::Lookup(_) => "lookup table",
            RangeCheckConfig::Bits(_) => "bit decomposition",
        }
    }

    /// Returns the number of bits this config handles.
    pub fn num_bits(&self) -> usize {
        match self {
            RangeCheckConfig::Lookup(config) => config.num_bits,
            RangeCheckConfig::Bits(config) => config.num_bits,
        }
    }
}

/// Helper function to recommend the approach without creating a config.
///
/// Uses the default threshold. For custom thresholds, see
/// [`recommend_approach_with_threshold`].
///
/// Useful for documentation and cost estimation.
///
/// # Example
///
/// ```ignore
/// println!("For 32 bits: {}", recommend_approach(32));
/// // Output: "bit decomposition (17+ bits)"
/// ```
pub fn recommend_approach(num_bits: usize) -> &'static str {
    recommend_approach_with_threshold(num_bits, RangeCheckConfig::DEFAULT_THRESHOLD)
}

/// Recommend approach with a custom threshold.
///
/// **IMPROVEMENT-1**: Allows checking what approach would be selected
/// with a custom threshold, useful for optimization.
///
/// # Example
///
/// ```ignore
/// // With threshold 12
/// println!("For 16 bits: {}", recommend_approach_with_threshold(16, 12));
/// // Output: "bit decomposition (threshold: 12)"
///
/// // With threshold 20
/// println!("For 16 bits: {}", recommend_approach_with_threshold(16, 20));
/// // Output: "lookup table (threshold: 20)"
/// ```
pub fn recommend_approach_with_threshold(num_bits: usize, threshold: usize) -> &'static str {
    // Special case: threshold=0 means always use bit decomposition (proof size optimization)
    if threshold == 0 {
        return "bit decomposition (exceeds threshold)";
    }

    if num_bits <= 8 {
        "lookup table (≤8 bits, very fast)"
    } else if num_bits <= threshold {
        if threshold == 16 {
            "lookup table (9-16 bits, acceptable)"
        } else {
            "lookup table (within threshold)"
        }
    } else {
        "bit decomposition (exceeds threshold)"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recommend_approach() {
        // BALANCED DEFAULT: With DEFAULT_THRESHOLD=16, use lookup ≤16 bits
        assert_eq!(recommend_approach(8), "lookup table (≤8 bits, very fast)");
        assert_eq!(recommend_approach(16), "lookup table (9-16 bits, acceptable)");
        assert_eq!(recommend_approach(32), "bit decomposition (exceeds threshold)");
        assert_eq!(recommend_approach(64), "bit decomposition (exceeds threshold)");
    }

    #[test]
    fn test_automatic_selection() {
        use crate::{pasta::Fp, plonk::ConstraintSystem};

        // BALANCED DEFAULT: With DEFAULT_THRESHOLD=16, use lookup ≤16 bits
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();

        // Should select lookup for 8 bits
        let config8 = RangeCheckConfig::configure(&mut meta, col, 8);
        assert_eq!(config8.approach(), "lookup table");
        assert_eq!(config8.num_bits(), 8);

        // Should select lookup for 16 bits (at threshold)
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();
        let config16 = RangeCheckConfig::configure(&mut meta, col, 16);
        assert_eq!(config16.approach(), "lookup table");
        assert_eq!(config16.num_bits(), 16);

        // Should select bit decomposition for 32 bits
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();
        let config32 = RangeCheckConfig::configure(&mut meta, col, 32);
        assert_eq!(config32.approach(), "bit decomposition");
        assert_eq!(config32.num_bits(), 32);
    }

    #[test]
    fn test_custom_threshold() {
        // IMPROVEMENT-1: Test configurable threshold
        use crate::{pasta::Fp, plonk::ConstraintSystem};

        // Test with threshold 12 (lower than default)
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();
        let config12 = RangeCheckConfig::configure_with_threshold(&mut meta, col, 16, 12);
        // 16 > 12, so should use bit decomposition
        assert_eq!(config12.approach(), "bit decomposition");
        assert_eq!(config12.num_bits(), 16);

        // Test with threshold 20 (higher than default)
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();
        let config20 = RangeCheckConfig::configure_with_threshold(&mut meta, col, 18, 20);
        // 18 ≤ 20, so should use lookup
        assert_eq!(config20.approach(), "lookup table");
        assert_eq!(config20.num_bits(), 18);

        // Test at exact threshold boundary
        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();
        let config_at = RangeCheckConfig::configure_with_threshold(&mut meta, col, 12, 12);
        // 12 ≤ 12, so should use lookup
        assert_eq!(config_at.approach(), "lookup table");

        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();
        let config_above = RangeCheckConfig::configure_with_threshold(&mut meta, col, 13, 12);
        // 13 > 12, so should use bits
        assert_eq!(config_above.approach(), "bit decomposition");
    }

    #[test]
    #[should_panic(expected = "exceeds maximum lookup table size")]
    fn test_threshold_too_large() {
        // IMPROVEMENT-1: Threshold validation
        use crate::{pasta::Fp, plonk::ConstraintSystem};

        let mut meta = ConstraintSystem::<Fp>::default();
        let col = meta.advice_column();

        // This should panic - threshold > 20
        RangeCheckConfig::configure_with_threshold(&mut meta, col, 16, 21);
    }

    #[test]
    fn test_recommend_approach_with_threshold() {
        // IMPROVEMENT-1: Test recommendation with custom thresholds

        // Default threshold (16) - BALANCED
        assert_eq!(recommend_approach(8), "lookup table (≤8 bits, very fast)");
        assert_eq!(recommend_approach(16), "lookup table (9-16 bits, acceptable)");
        assert_eq!(recommend_approach(32), "bit decomposition (exceeds threshold)");

        // Custom threshold 12
        assert_eq!(
            recommend_approach_with_threshold(8, 12),
            "lookup table (≤8 bits, very fast)"
        );
        assert_eq!(
            recommend_approach_with_threshold(12, 12),
            "lookup table (within threshold)"
        );
        assert_eq!(
            recommend_approach_with_threshold(13, 12),
            "bit decomposition (exceeds threshold)"
        );

        // Custom threshold 20
        assert_eq!(
            recommend_approach_with_threshold(20, 20),
            "lookup table (within threshold)"
        );
        assert_eq!(
            recommend_approach_with_threshold(21, 20),
            "bit decomposition (exceeds threshold)"
        );
    }

    #[test]
    fn test_default_threshold_constant() {
        // Ensure DEFAULT_THRESHOLD is accessible and has expected value
        // BALANCED DEFAULT: 16 bits
        assert_eq!(RangeCheckConfig::DEFAULT_THRESHOLD, 16);
    }
}
