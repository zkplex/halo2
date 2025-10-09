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
    /// Automatically configure the best range check approach.
    ///
    /// # Decision Logic
    ///
    /// - `num_bits ≤ 16`: Uses lookup table (fast, up to 65K rows)
    /// - `num_bits > 16`: Uses bit decomposition (small 2-row table, more constraints)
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
    /// // Automatically uses lookup for 16 bits
    /// let config = RangeCheckConfig::configure(meta, col, 16);
    /// // -> Uses RangeCheckLookupConfig internally
    ///
    /// // Automatically uses bit decomposition for 32 bits
    /// let config = RangeCheckConfig::configure(meta, col, 32);
    /// // -> Uses RangeCheckBitsConfig internally
    /// ```
    pub fn configure<F: PrimeField>(
        meta: &mut ConstraintSystem<F>,
        value_column: Column<Advice>,
        num_bits: usize,
    ) -> Self {
        // Decision threshold: 16 bits
        // - Lookup: 2^16 = 65,536 rows (acceptable)
        // - Bits: Any size, but 16 * 2 + 1 = 33 constraints vs 1 lookup
        const THRESHOLD: usize = 16;

        if num_bits <= THRESHOLD {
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
/// Useful for documentation and cost estimation.
///
/// # Example
///
/// ```ignore
/// println!("For 32 bits: {}", recommend_approach(32));
/// // Output: "bit decomposition (17+ bits)"
/// ```
pub fn recommend_approach(num_bits: usize) -> &'static str {
    const THRESHOLD: usize = 16;

    if num_bits <= 8 {
        "lookup table (≤8 bits, very fast)"
    } else if num_bits <= THRESHOLD {
        "lookup table (9-16 bits, acceptable)"
    } else {
        "bit decomposition (17+ bits)"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recommend_approach() {
        assert_eq!(recommend_approach(8), "lookup table (≤8 bits, very fast)");
        assert_eq!(recommend_approach(16), "lookup table (9-16 bits, acceptable)");
        assert_eq!(recommend_approach(32), "bit decomposition (17+ bits)");
        assert_eq!(recommend_approach(64), "bit decomposition (17+ bits)");
    }

    #[test]
    fn test_automatic_selection() {
        use crate::{pasta::Fp, plonk::ConstraintSystem};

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
}
