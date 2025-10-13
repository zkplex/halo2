//! Gadgets for common circuit patterns.
//!
//! This module provides ready-to-use gadgets for building circuits.
//!
//! # Range Check Gadgets
//!
//! Range checking is critical for safe field element comparisons in zero-knowledge circuits.
//! This module provides several range check implementations optimized for different use cases.
//!
//! ## Quick Guide: Which Range Check to Use?
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │ Do you have mixed value sizes in your circuit?             │
//! │ ├─ YES → Use RangeCheckManager (auto-optimizes)            │
//! │ └─ NO → Continue ↓                                          │
//! └─────────────────────────────────────────────────────────────┘
//!                                    ↓
//! ┌─────────────────────────────────────────────────────────────┐
//! │ What's your range size?                                     │
//! │ ├─ ≤ 2^16  → RangeCheckLookupConfig (1 constraint/check)   │
//! │ ├─ > 2^16  → RangeCheckBitsConfig (N+1 constraints/check)  │
//! │ └─ Custom → RangeCheckConfig (auto-selects best approach)  │
//! └─────────────────────────────────────────────────────────────┘
//! ```
//!
//! ## Comprehensive Example
//!
//! ```ignore
//! use halo2_proofs::plonk::gadgets::{
//!     range_check_manager::RangeCheckManager,
//!     range_check_lookup::RangeCheckLookupConfig,
//!     range_check_bits::RangeCheckBitsConfig,
//! };
//! use halo2_proofs::circuit::{SimpleFloorPlanner, Value};
//! use halo2_proofs::plonk::{Circuit, ConstraintSystem, Error};
//!
//! struct MyCircuit {
//!     small_value: u64,   // 0-255
//!     medium_value: u64,  // 0-65535
//!     large_value: u64,   // 0-4294967295
//! }
//!
//! impl Circuit<Fp> for MyCircuit {
//!     type Config = RangeCheckManager;
//!     type FloorPlanner = SimpleFloorPlanner;
//!
//!     fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
//!         // Manager handles 8/16/32/64-bit ranges automatically
//!         RangeCheckManager::configure(meta)
//!     }
//!
//!     fn synthesize(
//!         &self,
//!         config: Self::Config,
//!         mut layouter: impl Layouter<Fp>,
//!     ) -> Result<(), Error> {
//!         // Load all lookup tables once
//!         config.load(&mut layouter)?;
//!
//!         // Automatic optimization based on value size
//!         let (cell1, bits1) = config.assign_auto(
//!             &mut layouter,
//!             || "small",
//!             Value::known(Fp::from(self.small_value)),
//!         )?;
//!         assert_eq!(bits1, 8);  // Automatically uses 8-bit
//!
//!         let (cell2, bits2) = config.assign_auto(
//!             &mut layouter,
//!             || "medium",
//!             Value::known(Fp::from(self.medium_value)),
//!         )?;
//!         assert_eq!(bits2, 16);  // Automatically uses 16-bit
//!
//!         let (cell3, bits3) = config.assign_auto(
//!             &mut layouter,
//!             || "large",
//!             Value::known(Fp::from(self.large_value)),
//!         )?;
//!         assert_eq!(bits3, 32);  // Automatically uses 32-bit
//!
//!         Ok(())
//!     }
//! }
//! ```
//!
//! ## Edge Cases Reference
//!
//! ### Field Modulus Overflow
//!
//! **All range check gadgets enforce `num_bits < F::NUM_BITS`:**
//!
//! ```ignore
//! use pasta_curves::pallas::Base as Fp;  // 255 bits
//!
//! // ❌ PANIC: These exceed field modulus
//! // RangeCheckLookupConfig::configure(meta, col, 255);
//! // RangeCheckBitsConfig::configure(meta, col, 256);
//!
//! // ✅ OK: Maximum safe values
//! RangeCheckLookupConfig::configure(meta, col, 254);
//! RangeCheckBitsConfig::configure(meta, col, 254);
//! ```
//!
//! ### Lookup Table Size Limits
//!
//! ```ignore
//! // ✅ Efficient lookup tables:
//! RangeCheckLookupConfig::configure(meta, col, 8);   // 256 rows
//! RangeCheckLookupConfig::configure(meta, col, 16);  // 65K rows
//!
//! // ⚠️  Large but allowed:
//! RangeCheckLookupConfig::configure(meta, col, 20);  // 1M rows
//!
//! // ❌ PANIC: Too large for lookup
//! // RangeCheckLookupConfig::configure(meta, col, 32);  // 4.3B rows
//! ```
//!
//! ### Unsupported Bit Sizes (Manager Only)
//!
//! ```ignore
//! let manager = RangeCheckManager::configure(meta);
//!
//! // ✅ Supported sizes: 8, 16, 32, 64
//! manager.assign_with_bits(&mut layouter, || "val", value, 8)?;
//! manager.assign_with_bits(&mut layouter, || "val", value, 16)?;
//!
//! // ❌ PANIC: Unsupported sizes
//! // manager.assign_with_bits(&mut layouter, || "val", value, 24)?;
//! // manager.assign_with_bits(&mut layouter, || "val", value, 100)?;
//! ```
//!
//! ### Unknown Values and Hints
//!
//! ```ignore
//! // Without hint: defaults to 32-bit (balanced choice)
//! let (cell, bits) = manager.assign_auto(
//!     &mut layouter,
//!     || "unknown",
//!     Value::unknown(),
//! )?;
//! assert_eq!(bits, 32);
//!
//! // With hint: optimizes for expected size
//! let (cell, bits) = manager.assign_auto_with_hint(
//!     &mut layouter,
//!     || "unknown",
//!     Value::unknown(),
//!     Some(16),  // Hint: expect 16-bit value
//! )?;
//! assert_eq!(bits, 16);
//!
//! // ❌ PANIC: Hint exceeds maximum
//! // manager.assign_auto_with_hint(..., Some(100))?;
//! ```
//!
//! ## Performance Comparison
//!
//! | Range | Lookup Table | Constraints | Best For |
//! |-------|--------------|-------------|----------|
//! | 8-bit | 256 rows | 1 | Bytes, small indices |
//! | 16-bit | 65K rows | 1 | Port numbers, offsets |
//! | 32-bit | 2 rows (bits) | 33 | Large integers, amounts |
//! | 64-bit | 2 rows (bits) | 65 | u64 values, timestamps |
//!
//! ## Security Best Practices
//!
//! 1. **Always range-check before comparisons** - Field elements have no natural ordering
//! 2. **Check modulus limits** - Ensure `num_bits < F::NUM_BITS`
//! 3. **Match range sizes** - Comparing different-sized ranges may not match intent
//! 4. **Use the linter** - Run `cs.lint_comparisons()` to catch issues
//!
//! See individual module documentation for detailed API references.

pub mod range_check_lookup;
pub mod range_check_bits;
pub mod range_check_auto;
pub mod range_check_manager;
pub mod range_check_strategy;
pub mod range_checked;
pub mod comparison;
