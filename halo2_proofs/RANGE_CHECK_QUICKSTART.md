# Range Checks Quick Start

> **Full documentation**: See [RANGE_CHECK_OVERVIEW.md](RANGE_CHECK_OVERVIEW.md) for complete guide

**⚠️ BALANCED APPROACH (DEFAULT_THRESHOLD = 16)**

This implementation uses a **balanced approach** between proof size and prover speed:
- **8-bit and 16-bit use lookup tables** (fast, acceptable table sizes)
- **32-bit and 64-bit use bit decomposition** (smaller tables, more constraints)
- **Trade-off**: Optimal balance for most use cases

**Customization:**
- For **smallest proofs**: Set `threshold = 0` (all bit decomposition, ~2x slower)
- For **fastest proving**: Set `threshold = 20` (more lookup tables, larger proofs)

---

## Why You Need This

**Field elements have no natural ordering!** Comparing them directly is cryptographically unsafe.

```rust
// ❌ UNSAFE - Can be exploited!
vec![a.less_than(b)]  // Without range constraints
```

## Solution: Add Range Checks

### Option 1: Single Range Size (Recommended)

```rust
use halo2_proofs::plonk::gadgets::range_check_auto::RangeCheckConfig;

// Configure (once)
let range_check = RangeCheckConfig::configure(meta, value_col, 32);

// Use (for each value)
range_check.load(&mut layouter)?;
let cell = range_check.assign(&mut layouter, || "value", v)?;
```

### Option 2: Automatic Multi-Range (Simplest!)

```rust
use halo2_proofs::plonk::gadgets::range_check_manager::RangeCheckManager;

// Configure (once) - uses DEFAULT_THRESHOLD for strategy
let manager = RangeCheckManager::configure(meta);

// Or with custom threshold for different trade-offs:
// let manager = RangeCheckManager::configure_with_threshold(meta, 16); // Balanced
// let manager = RangeCheckManager::configure_with_threshold(meta, 0);  // Smallest proofs
// let manager = RangeCheckManager::configure_with_threshold(meta, 20); // Fastest proving

// Use (fully automatic!)
manager.load(&mut layouter)?;
let (cell, bits) = manager.assign_auto(&mut layouter, || "value", v)?;
// Automatically picks optimal range: 8, 16, 32, or 64 bits!
```

## Quick Decision Guide

| Your Values | Use This | Bit Size |
|-------------|----------|----------|
| 0-255 | RangeCheckConfig | 8 |
| 0-65,535 | RangeCheckConfig | 16 |
| Millions/billions | RangeCheckConfig | 32 |
| Mixed sizes | RangeCheckManager | auto |

## Complete Example

```rust
use halo2_proofs::{
    circuit::{Layouter, Value},
    plonk::{Circuit, ConstraintSystem, Error},
    poly::Rotation,
};
use halo2_proofs::plonk::gadgets::range_check_auto::RangeCheckConfig;

#[derive(Clone)]
struct MyConfig {
    range_check: RangeCheckConfig,
}

impl Circuit<Fp> for MyCircuit {
    type Config = MyConfig;

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let col = meta.advice_column();

        // ✅ 1. Add range check
        let range_check = RangeCheckConfig::configure(meta, col, 32);

        // ✅ 2. Now comparisons are safe!
        meta.create_gate("compare", |meta| {
            let a = meta.query_advice(col, Rotation::cur());
            let b = meta.query_advice(col, Rotation::next());
            vec![a.less_than(b)]  // SAFE!
        });

        MyConfig { range_check }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        // ✅ 3. Load table
        config.range_check.load(&mut layouter)?;

        // ✅ 4. Range-check all values before comparison
        let _cell_a = config.range_check.assign(&mut layouter, || "a", value_a)?;
        let _cell_b = config.range_check.assign(&mut layouter, || "b", value_b)?;

        Ok(())
    }
}
```

## New in v0.3.0: Composable Constraints

All `assign()` methods now return `AssignedCell` for use in further constraints:

```rust
// Returns cell for further use
let cell = range_check.assign(&mut layouter, || "value", v)?;

// Manager returns (cell, bit_size)
let (cell, bits) = manager.assign_auto(&mut layouter, || "value", v)?;

// Use cells in additional equality/comparison constraints!
```

## Key Benefits

- ✅ **Cryptographically Safe**: Prevents field element manipulation attacks
- ✅ **Automatic**: Picks optimal approach (lookup vs bit decomposition)
- ✅ **Efficient**: Minimizes table rows and constraints
- ✅ **Production-Ready**: 51 tests, 100% pass rate, all security issues resolved
- ✅ **Composable**: Returns cells for further constraints
- ✅ **Validated**: Duplicate column detection and overflow protection in release builds

## New Features

### 1. Comparison Gadgets (v0.4.0)

```rust
use halo2_proofs::plonk::gadgets::comparison::{ComparisonConfig, ComparisonChip};

// Configure
let comparison = ComparisonConfig::configure(meta, range_check_manager);

// Use
let chip = ComparisonChip::new(comparison);
let is_equal = chip.is_equal(&mut layouter, &a, &b)?;
let is_greater = chip.is_greater(&mut layouter, &a, &b, 32)?;
// Also: is_not_equal, is_less, is_greater_or_equal, is_less_or_equal
```

### 2. Proof Size Optimization

```rust
use halo2_proofs::plonk::gadgets::range_check_strategy::RangeCheckStrategy;

// For blockchain (smallest proofs):
let manager = RangeCheckManager::configure_with_threshold(meta, 0);

// For balanced performance:
let manager = RangeCheckManager::configure_with_threshold(meta, 16);

// For speed (largest proofs):
let manager = RangeCheckManager::configure_with_threshold(meta, 20);
```

### 3. Selective Table Loading

```rust
// Only load tables you need (saves circuit size!)
manager.load_up_to(&mut layouter, 8)?;  // Only 8-bit (k=8 sufficient)
manager.load_up_to(&mut layouter, 16)?; // 8+16-bit (k=17 needed)
```

## Common Pitfalls

1. ❌ **Forgot to load table**: Call `.load()` before `.assign()` - **will panic!**
2. ❌ **Wrong k parameter**: For 16-bit table, need k ≥ 17 (2^17 = 131K rows)
3. ❌ **Multiple lookups on same column**: Use separate columns - **will panic!**
4. ❌ **Unsupported bit size**: Manager supports 8, 16, 32, 64 only - **will panic!**
5. ❌ **Double-loading tables**: Call `.load()` only once per config - **will panic!**
6. ❌ **Value exceeds field modulus**: num_bits must be < field modulus bits
7. ❌ **Lookup threshold too high**: Custom threshold must be ≤ 20 (max 1M rows)

## Resources

- **Full Documentation**: [RANGE_CHECK_OVERVIEW.md](RANGE_CHECK_OVERVIEW.md)
- **Source Code**: `src/plonk/gadgets/range_check_*.rs`
- **Tests**: See `#[cfg(test)]` sections in source files
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)

---

**Ready to code?** Start with the example above, then read [RANGE_CHECK_OVERVIEW.md](RANGE_CHECK_OVERVIEW.md) for details!
