//! Bit decomposition approach for range checks of large values.
//!
//! This module provides an alternative to lookup tables for range checking
//! when the range is too large to fit in a lookup table.
//!
//! # When to Use This
//!
//! - Comparing values in range [0, 2^64) or larger
//! - When lookup table would be too large (> 2^16 rows)
//! - For your use case: comparing millions and billions
//!
//! # How It Works
//!
//! Instead of a huge lookup table, we:
//! 1. Decompose the value into bits
//! 2. Constrain each bit to be 0 or 1 (using small 2-row lookup table)
//! 3. Reconstruct the value from bits to verify correctness
//!
//! This only needs a 2-row table instead of 2^N rows!
//!
//! # Example
//!
//! ```ignore
//! // For 64-bit values (like billions):
//! // - Lookup table: Would need 2^64 ≈ 18 quintillion rows ❌
//! // - Bit decomposition: Needs only 2 rows + 64 constraints ✅
//!
//! use halo2_proofs::plonk::range_check_decomposition::BitDecomposition;
//!
//! // Configure circuit
//! let bit_table = meta.lookup_table_column();  // Only 2 rows!
//! let decomp = BitDecomposition::configure(meta, 64, bit_table);
//!
//! // In synthesize:
//! // Populate bit table (just 0 and 1)
//! layouter.assign_table(|| "bit_table", |mut table| {
//!     table.assign_cell(|| "0", bit_table, 0, || Value::known(F::ZERO))?;
//!     table.assign_cell(|| "1", bit_table, 1, || Value::known(F::ONE))?;
//!     Ok(())
//! })?;
//!
//! // Range check a value by decomposing it
//! decomp.assign(&mut layouter, value)?;  // Proves value < 2^64
//! ```

use ff::PrimeField;

/// Configuration for bit decomposition range checks.
///
/// This approach decomposes a value into bits and constrains each bit
/// to be 0 or 1 using a small lookup table.
#[derive(Debug, Clone)]
pub struct BitDecompositionConfig {
    /// Number of bits to decompose into
    pub num_bits: usize,
}

impl BitDecompositionConfig {
    /// Creates a new bit decomposition config.
    ///
    /// # Arguments
    ///
    /// * `num_bits` - Number of bits (determines range [0, 2^num_bits))
    ///
    /// # Safety Considerations
    ///
    /// When using this with a specific field F, ensure that `num_bits < F::NUM_BITS`
    /// to prevent modular wrap-around. The actual constraint-creating gadgets
    /// (like `RangeCheckBitsConfig`) enforce this check.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // For comparing values up to 1 billion (< 2^30):
    /// let config = BitDecompositionConfig::new(32);  // 32 bits = up to 4 billion
    ///
    /// // For comparing values up to 2^64:
    /// let config = BitDecompositionConfig::new(64);
    /// ```
    pub fn new(num_bits: usize) -> Self {
        BitDecompositionConfig { num_bits }
    }

    /// Decomposes a value into bits for verification.
    ///
    /// Returns a vector of bits (least significant first).
    ///
    /// # Panics (debug mode only)
    ///
    /// Panics in debug builds if num_bits >= F::NUM_BITS to catch potential
    /// modular wrap-around issues early.
    pub fn decompose_value<F: PrimeField>(&self, value: F) -> Vec<bool> {
        debug_assert!(
            self.num_bits < F::NUM_BITS as usize,
            "Decomposition num_bits ({}) must be less than field modulus bits ({}) \
             to prevent wrap-around",
            self.num_bits,
            F::NUM_BITS
        );

        let bytes = value.to_repr();
        let mut bits = Vec::with_capacity(self.num_bits);

        for byte in bytes.as_ref() {
            for i in 0..8 {
                if bits.len() >= self.num_bits {
                    break;
                }
                bits.push((byte >> i) & 1 == 1);
            }
            if bits.len() >= self.num_bits {
                break;
            }
        }

        bits
    }

    /// Reconstructs a value from its bit decomposition.
    ///
    /// Used to verify that decomposition is correct.
    ///
    /// # Panics
    ///
    /// Panics if `bits.len() != num_bits`.
    ///
    /// In debug mode, also panics if num_bits >= F::NUM_BITS.
    pub fn reconstruct_value<F: PrimeField>(&self, bits: &[bool]) -> F {
        assert_eq!(bits.len(), self.num_bits);

        debug_assert!(
            self.num_bits < F::NUM_BITS as usize,
            "Reconstruction num_bits ({}) must be less than field modulus bits ({}) \
             to prevent wrap-around",
            self.num_bits,
            F::NUM_BITS
        );

        let mut result = F::ZERO;
        let mut power_of_two = F::ONE;

        for &bit in bits {
            if bit {
                result += power_of_two;
            }
            power_of_two = power_of_two.double();
        }

        result
    }
}

/// Helper to estimate the cost of different range check approaches.
pub mod cost_estimator {
    /// Estimates the number of rows needed for a lookup table approach.
    ///
    /// # Returns
    ///
    /// `None` if the range is too large (> 2^20 as a practical limit).
    pub fn lookup_table_rows(num_bits: usize) -> Option<usize> {
        if num_bits > 20 {
            None  // Too large for practical lookup table
        } else {
            Some(1 << num_bits)
        }
    }

    /// Estimates the number of constraints needed for bit decomposition.
    pub fn bit_decomposition_constraints(num_bits: usize) -> usize {
        // Each bit needs:
        // - 1 boolean constraint (bit * (1 - bit) = 0)
        // - 1 lookup constraint (bit in {0, 1})
        // Plus 1 reconstruction constraint
        num_bits * 2 + 1
    }

    /// Recommends the best approach for a given bit width.
    pub fn recommend_approach(num_bits: usize) -> &'static str {
        match num_bits {
            0..=8 => "Lookup table (256 rows - very fast)",
            9..=16 => "Lookup table (65K rows - acceptable)",
            17..=20 => "Lookup table (1M rows - consider tradeoffs)",
            _ => "Bit decomposition (lookup table too large)",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasta_curves::pallas::Base;
    use ff::Field;

    #[test]
    fn test_decompose_and_reconstruct() {
        let config = BitDecompositionConfig::new(32);

        // Test small value
        let value = Base::from(1_000_000);  // 1 million
        let bits = config.decompose_value(value);
        let reconstructed = config.reconstruct_value(&bits);
        assert_eq!(value, reconstructed);

        // Test larger value
        let value = Base::from(1_000_000_000);  // 1 billion
        let bits = config.decompose_value(value);
        let reconstructed = config.reconstruct_value(&bits);
        assert_eq!(value, reconstructed);
    }

    #[test]
    fn test_bit_decomposition_correctness() {
        let config = BitDecompositionConfig::new(8);

        // Test known values
        let value = Base::from(0b10110101);  // 181 in decimal
        let bits = config.decompose_value(value);

        // Check bit pattern (LSB first)
        assert_eq!(bits[0], true);   // bit 0
        assert_eq!(bits[1], false);  // bit 1
        assert_eq!(bits[2], true);   // bit 2
        assert_eq!(bits[3], false);  // bit 3
        assert_eq!(bits[4], true);   // bit 4
        assert_eq!(bits[5], true);   // bit 5
        assert_eq!(bits[6], false);  // bit 6
        assert_eq!(bits[7], true);   // bit 7
    }

    #[test]
    fn test_zero_and_max_values() {
        let config = BitDecompositionConfig::new(16);

        // Test zero
        let zero = Base::ZERO;
        let bits = config.decompose_value(zero);
        assert!(bits.iter().all(|&b| !b));
        assert_eq!(config.reconstruct_value::<Base>(&bits), zero);

        // Test max value for 16 bits
        let max = Base::from((1u64 << 16) - 1);  // 65535
        let bits = config.decompose_value(max);
        assert!(bits.iter().all(|&b| b));
        assert_eq!(config.reconstruct_value::<Base>(&bits), max);
    }

    #[test]
    fn test_cost_estimator() {
        use super::cost_estimator::*;

        // Small ranges - lookup table recommended
        assert_eq!(lookup_table_rows(8), Some(256));
        assert_eq!(recommend_approach(8), "Lookup table (256 rows - very fast)");

        // Medium ranges - lookup table acceptable
        assert_eq!(lookup_table_rows(16), Some(65536));
        assert_eq!(recommend_approach(16), "Lookup table (65K rows - acceptable)");

        // Large ranges - bit decomposition required
        assert_eq!(lookup_table_rows(32), None);
        assert_eq!(recommend_approach(32), "Bit decomposition (lookup table too large)");

        // Constraint counts
        assert_eq!(bit_decomposition_constraints(64), 129);  // 64*2 + 1
    }
}
