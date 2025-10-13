//! Range check strategy selection for proof size vs speed trade-offs
//!
//! This module provides a configuration interface for choosing between
//! lookup tables and bit decomposition based on application requirements.

/// Strategy for range check implementation
///
/// Allows users to choose trade-off between proof size and prover speed:
///
/// - **AutoOptimal**: Automatically selects best approach (lookup ≤16 bits, bits >16 bits)
/// - **PreferLookup**: Prefer lookup tables (faster proving, larger proofs)
/// - **PreferBits**: Prefer bit decomposition (slower proving, smaller proofs)
/// - **ForceLookup**: Always use lookup tables (fails if range too large)
/// - **ForceBits**: Always use bit decomposition (optimal for proof size)
///
/// # Performance Comparison
///
/// | Strategy | Proof Size | Prover Time | Use Case |
/// |----------|-----------|-------------|----------|
/// | AutoOptimal | Medium | Medium | Balanced (default) |
/// | PreferLookup | Large | Fast | Speed-critical applications |
/// | PreferBits | Small | Slow | Blockchain/on-chain verification |
/// | ForceLookup | Largest | Fastest | Small ranges only (≤20 bits) |
/// | ForceBits | Smallest | Slowest | Minimal proof size required |
///
/// # Example
///
/// ```ignore
/// use halo2_proofs::plonk::gadgets::range_check_strategy::RangeCheckStrategy;
///
/// // For blockchain apps (minimize proof size):
/// let strategy = RangeCheckStrategy::PreferBits;
///
/// // For local verification (maximize speed):
/// let strategy = RangeCheckStrategy::PreferLookup;
///
/// // Let the system decide:
/// let strategy = RangeCheckStrategy::AutoOptimal;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeCheckStrategy {
    /// Automatically select optimal approach based on bit size
    ///
    /// - ≤16 bits: Use lookup tables (fast, acceptable table size)
    /// - >16 bits: Use bit decomposition (smaller proofs)
    ///
    /// This is the default and recommended for most use cases.
    AutoOptimal,

    /// Prefer lookup tables when possible
    ///
    /// Uses lookup up to 20 bits (1M rows), then falls back to bit decomposition.
    ///
    /// **Trade-offs:**
    /// - ✅ Faster proving (lookup is ~2x faster than bits)
    /// - ✅ Fewer constraints
    /// - ❌ Larger proofs (~100 bytes per lookup argument)
    /// - ❌ Larger table sizes (can affect memory usage)
    ///
    /// **Use when:** Prover speed is critical and proof size is not a concern.
    PreferLookup,

    /// Prefer bit decomposition when possible
    ///
    /// Uses bit decomposition for all ranges, regardless of size.
    ///
    /// **Trade-offs:**
    /// - ✅ Smaller proofs (no lookup argument overhead)
    /// - ✅ Tiny tables (2 rows for all bit sizes)
    /// - ❌ Slower proving (~2x slower than lookup)
    /// - ❌ More constraints (N constraints for N-bit range)
    ///
    /// **Use when:** Proof size is critical (e.g., blockchain verification).
    PreferBits,

    /// Force lookup tables for all ranges
    ///
    /// **CAUTION:** Will panic if bit size > 20 (table too large).
    ///
    /// Only use this if you know all your values fit in small ranges.
    ForceLookup,

    /// Force bit decomposition for all ranges
    ///
    /// Guarantees minimal proof size by avoiding all lookup tables.
    ///
    /// **Use when:** Absolute minimal proof size is required.
    ForceBits,
}

impl Default for RangeCheckStrategy {
    fn default() -> Self {
        RangeCheckStrategy::AutoOptimal
    }
}

impl RangeCheckStrategy {
    /// Determine threshold (in bits) for this strategy
    ///
    /// Returns the maximum bit size that should use lookup tables.
    /// Values above this threshold will use bit decomposition.
    ///
    /// # Returns
    ///
    /// - `AutoOptimal`: 16 bits (balanced)
    /// - `PreferLookup`: 20 bits (maximum practical lookup size)
    /// - `PreferBits`: 0 bits (never use lookup)
    /// - `ForceLookup`: 20 bits (with panic on exceeding)
    /// - `ForceBits`: 0 bits (never use lookup)
    pub fn threshold(&self) -> usize {
        match self {
            RangeCheckStrategy::AutoOptimal => 16,
            RangeCheckStrategy::PreferLookup => 20,
            RangeCheckStrategy::PreferBits => 0,
            RangeCheckStrategy::ForceLookup => 20,
            RangeCheckStrategy::ForceBits => 0,
        }
    }

    /// Check if strategy allows fallback to bit decomposition
    ///
    /// Returns `false` only for `ForceLookup` (which panics instead).
    pub fn allows_bits_fallback(&self) -> bool {
        !matches!(self, RangeCheckStrategy::ForceLookup)
    }

    /// Get human-readable description of this strategy
    pub fn description(&self) -> &'static str {
        match self {
            RangeCheckStrategy::AutoOptimal =>
                "Balanced: lookup ≤16 bits, bit decomposition >16 bits",
            RangeCheckStrategy::PreferLookup =>
                "Fast proving: lookup ≤20 bits, bit decomposition >20 bits",
            RangeCheckStrategy::PreferBits =>
                "Small proofs: always use bit decomposition",
            RangeCheckStrategy::ForceLookup =>
                "Force lookup (panic if >20 bits)",
            RangeCheckStrategy::ForceBits =>
                "Force bit decomposition (minimal proof size)",
        }
    }

    /// Parse strategy from string (for CLI arguments)
    ///
    /// # Valid values
    ///
    /// - "auto", "optimal", "balanced" → AutoOptimal
    /// - "fast", "speed", "lookup" → PreferLookup
    /// - "small", "size", "bits" → PreferBits
    /// - "force-lookup" → ForceLookup
    /// - "force-bits" → ForceBits
    ///
    /// Case-insensitive.
    pub fn from_str(s: &str) -> Result<Self, String> {
        let s_lower = s.to_lowercase();
        match s_lower.as_str() {
            "auto" | "optimal" | "balanced" => Ok(RangeCheckStrategy::AutoOptimal),
            "fast" | "speed" | "lookup" => Ok(RangeCheckStrategy::PreferLookup),
            "small" | "size" | "bits" => Ok(RangeCheckStrategy::PreferBits),
            "force-lookup" => Ok(RangeCheckStrategy::ForceLookup),
            "force-bits" => Ok(RangeCheckStrategy::ForceBits),
            _ => Err(format!(
                "Invalid strategy '{}'. Valid values: auto, fast, small, force-lookup, force-bits",
                s
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_thresholds() {
        assert_eq!(RangeCheckStrategy::AutoOptimal.threshold(), 16);
        assert_eq!(RangeCheckStrategy::PreferLookup.threshold(), 20);
        assert_eq!(RangeCheckStrategy::PreferBits.threshold(), 0);
        assert_eq!(RangeCheckStrategy::ForceLookup.threshold(), 20);
        assert_eq!(RangeCheckStrategy::ForceBits.threshold(), 0);
    }

    #[test]
    fn test_fallback() {
        assert!(RangeCheckStrategy::AutoOptimal.allows_bits_fallback());
        assert!(RangeCheckStrategy::PreferLookup.allows_bits_fallback());
        assert!(RangeCheckStrategy::PreferBits.allows_bits_fallback());
        assert!(!RangeCheckStrategy::ForceLookup.allows_bits_fallback());
        assert!(RangeCheckStrategy::ForceBits.allows_bits_fallback());
    }

    #[test]
    fn test_parse() {
        assert_eq!(
            RangeCheckStrategy::from_str("auto").unwrap(),
            RangeCheckStrategy::AutoOptimal
        );
        assert_eq!(
            RangeCheckStrategy::from_str("FAST").unwrap(),
            RangeCheckStrategy::PreferLookup
        );
        assert_eq!(
            RangeCheckStrategy::from_str("Small").unwrap(),
            RangeCheckStrategy::PreferBits
        );
        assert!(RangeCheckStrategy::from_str("invalid").is_err());
    }

    #[test]
    fn test_default() {
        assert_eq!(
            RangeCheckStrategy::default(),
            RangeCheckStrategy::AutoOptimal
        );
    }
}