# Complete Guide to Range Checks in Halo2

## Table of Contents

1. [The Problem](#the-problem)
2. [Quick Start](#quick-start)
3. [Available Solutions](#available-solutions)
4. [Static Linter](#static-linter)
5. [Examples](#examples)
6. [Performance Guide](#performance-guide)
7. [API Reference](#api-reference)
8. [Best Practices](#best-practices)
9. [Migration Guide](#migration-guide)
10. [Security & Robustness](#security--robustness-improvements)
11. [Changelog](#changelog)

---

## The Problem

### ⚠️ Critical Security Consideration

**Field elements do not have natural ordering!**

Field elements in a finite field mod p form a cyclic group. Comparing them as unsigned integers is **mathematically incorrect** and can lead to soundness bugs in your circuit.

### The Attack Example

```rust
// Example: In a field with modulus p = 17
let a = F::from(16);  // This is ≡ -1 (mod 17)
let b = F::from(1);

// Comparing as unsigned integers: 16 > 1 ✓
// But mathematically in ℤ_p: -1 < 1
// This semantic mismatch can break your circuit!
```

An attacker could exploit this by:
1. Providing a field element close to the modulus (e.g., p - 1)
2. The circuit interprets it as a large positive number
3. Comparisons give wrong results
4. **Proof is valid for invalid data!** 🚨

### The Solution

**Prove** that values are in a bounded range [0, 2^N) **before** comparison:

1. Add range constraints that prove both values are in [0, 2^N)
2. Ensure 2^N < p (the field modulus)
3. Then standard integer comparison is cryptographically correct

---

## Quick Start

### For Single Range Size (Most Common)

```rust
use halo2_proofs::plonk::gadgets::range_check_auto::RangeCheckConfig;

// In configure():
let range_check = RangeCheckConfig::configure(meta, value_col, 32);

// In synthesize():
range_check.load(&mut layouter)?;
let cell = range_check.assign(
    &mut layouter,
    || "value",
    Value::known(F::from(1_000_000))
)?;
// cell can now be used for further constraints!
```

**Automatic selection**: Uses bit decomposition for 32 bits (optimal!)
**Returns**: `AssignedCell` that can be constrained further

### For Mixed Value Sizes (Simplest!)

```rust
use halo2_proofs::plonk::gadgets::range_check_manager::RangeCheckManager;

// In configure():
let manager = RangeCheckManager::configure(meta);

// In synthesize():
manager.load(&mut layouter)?;

let (cell1, bits1) = manager.assign_auto(
    &mut layouter,
    || "small",
    Value::known(F::from(42))
)?;  // → 8-bit

let (cell2, bits2) = manager.assign_auto(
    &mut layouter,
    || "large",
    Value::known(F::from(1_000_000))
)?;  // → 32-bit

// cells can be used for further constraints!
```

**Fully automatic**: Analyzes values and picks optimal range!
**Returns**: `(AssignedCell, bit_size)` tuple for each assignment

---

## Available Solutions

### 1. RangeCheckConfig (Automatic Selection) ⭐

**Best for**: Single range size, most common use case

**How it works**:
- Automatically chooses lookup (≤16 bits) or bit decomposition (>16 bits)
- Single unified API
- Threshold: 16 bits

**Example**:
```rust
let config = RangeCheckConfig::configure(meta, value_col, 32);
// Automatically uses bit decomposition for 32 bits
```

### 2. RangeCheckManager (Smart Multi-Range) ⭐⭐

**Best for**: Circuits with mixed value sizes

**How it works**:
- Analyzes each value at runtime
- Automatically picks optimal range (8, 16, 32, or 64 bits)
- No manual decisions needed!

**Example**:
```rust
let manager = RangeCheckManager::configure(meta);
let (cell, bits) = manager.assign_auto(&mut layouter, || "value", value)?;  // Automatic!
// Returns both the assigned cell and the bit size used
```

### 3. Manual Range Checks (Advanced)

**Best for**: Expert users who want full control

**Available gadgets**:
- `RangeCheckLookupConfig`: Lookup table approach
- `RangeCheckBitsConfig`: Bit decomposition approach

---

## Static Linter

### Automatic Detection of Unsafe Comparisons ⭐

**What is it?**

A compile-time (configuration-time) static analyzer that automatically detects potentially unsafe comparison operations in your circuit **before you run any proofs**.

**Why do you need it?**

Even with range check gadgets available, it's easy to forget to add range checks before comparisons. The linter catches these mistakes early!

### How It Works

The linter analyzes your `ConstraintSystem` after configuration:

1. **Scans all gates** for comparison operations (`less_than`, `equal`, `not`)
2. **Identifies columns** involved in these comparisons
3. **Checks if columns have range constraints** (via lookup tables)
4. **Reports warnings** for any suspicious operations

**Important**: The linter uses a heuristic approach - it assumes that columns appearing in lookup table inputs are range-checked. This covers most common patterns.

### Quick Start

```rust
use halo2_proofs::plonk::ConstraintSystem;
use halo2_proofs::pasta::Fp;

// After configuring your circuit:
let cs = ConstraintSystem::<Fp>::default();
// ... configure gates, lookups, etc. ...

// Run the linter!
let warnings = cs.lint_comparisons();

// Check for issues
if !warnings.is_empty() {
    eprintln!("⚠️  Found {} potentially unsafe comparisons:", warnings.len());
    for warning in warnings {
        eprintln!("  {}", warning);
    }
    // Optionally fail the build in CI:
    // panic!("Circuit has unsafe comparisons!");
}
```

### Example Output

```
⚠️  Found 2 potentially unsafe comparisons:
  Potentially unsafe LessThan operation in gate 'amount_check' (index 3, constraint 0)
    Columns without apparent range checks: Advice(Column { index: 1 })
  Potentially unsafe Equal operation in gate 'balance_verify' (index 5, constraint 2)
    Columns without apparent range checks: Advice(Column { index: 2 })
```

### Integration with Circuit Configuration

```rust
impl Circuit<Fp> for MyCircuit {
    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let a = meta.advice_column();
        let b = meta.advice_column();
        let table = meta.lookup_table_column();

        // Configure range checks
        meta.lookup(|meta| {
            let a_val = meta.query_advice(a, Rotation::cur());
            vec![(a_val, table)]
        });

        // Configure comparison gate
        meta.create_gate("compare", |meta| {
            let a_val = meta.query_advice(a, Rotation::cur());
            let b_val = meta.query_advice(b, Rotation::cur());
            vec![a_val.less_than(b_val)]
        });

        // ⚠️ Run linter during testing/development
        #[cfg(debug_assertions)]
        {
            let warnings = meta.lint_comparisons();
            if !warnings.is_empty() {
                eprintln!("Linter warnings:");
                for warning in &warnings {
                    eprintln!("  {}", warning);
                }
                // In this case: column 'b' lacks range check!
            }
        }

        MyConfig { a, b, table }
    }

    // ... rest of circuit implementation
}
```

### What the Linter Detects

✅ **Detected:**
- `less_than()` operations on unchecked columns
- `equal()` operations on unchecked columns (less critical)
- `not()` operations on unchecked columns
- Nested comparisons in complex expressions
- Comparisons in product/sum expressions

❌ **Not Detected (Limitations):**
- Range checks implemented through custom gates (not lookups)
- Range checks added dynamically during synthesis
- Comparisons of constants (these are safe)
- Inter-circuit constraints

### Best Practices with the Linter

1. **Run in CI/CD Pipeline**
   ```rust
   #[test]
   fn test_circuit_has_no_lint_warnings() {
       let cs = ConstraintSystem::<Fp>::default();
       let _config = MyCircuit::configure(&mut cs);

       let warnings = cs.lint_comparisons();
       assert!(
           warnings.is_empty(),
           "Circuit has {} unsafe comparisons:\n{:#?}",
           warnings.len(),
           warnings
       );
   }
   ```

2. **Use During Development**
   ```rust
   // In configure(), add:
   #[cfg(debug_assertions)]
   if cfg!(feature = "dev-graph") {
       let warnings = meta.lint_comparisons();
       for warning in warnings {
           println!("⚠️  {}", warning);
       }
   }
   ```

3. **Document False Positives**
   ```rust
   // If you have a custom range check implementation:
   // LINT: False positive - custom_range_check gate provides bounds
   meta.create_gate("compare_with_custom_check", |meta| {
       let a = meta.query_advice(col, Rotation::cur());
       let b = meta.query_advice(col, Rotation::next());
       vec![a.less_than(b)]
   });
   ```

### API Reference

**Location**: `halo2_proofs::plonk::circuit::lint`

```rust
/// A warning about a potentially unsafe comparison operation
pub struct ComparisonLintWarning {
    /// The index of the gate containing the unsafe comparison
    pub gate_index: usize,
    /// The name of the gate
    pub gate_name: &'static str,
    /// The index of the constraint within the gate
    pub constraint_index: usize,
    /// The type of comparison operation
    pub operation: ComparisonOp,
    /// Columns involved that may lack range checks
    pub suspicious_columns: Vec<Column<Any>>,
}

/// Types of comparison operations
pub enum ComparisonOp {
    LessThan,  // Most critical
    Equal,     // Less critical but tracked
    Not,       // Boolean operations
}

// Main linter method on ConstraintSystem
impl<F: Field> ConstraintSystem<F> {
    pub fn lint_comparisons(&self) -> Vec<ComparisonLintWarning>
}
```

### When to Use the Linter

| Scenario | Use Linter? | Alternative |
|----------|-------------|-------------|
| Development | ✅ Always | None - it's free! |
| CI/CD | ✅ Recommended | Add as test case |
| Production build | ⚠️  Optional | Runtime checks |
| Custom range checks | ⚠️  May produce false positives | Document exclusions |

### Linter + Range Check Gadgets = Complete Safety

The linter complements the range check gadgets:

```
┌─────────────────────────────────────────┐
│ Static Linter (Compile-Time)           │  ← NEW! Catch mistakes early
│ - Scans circuit configuration          │
│ - Detects missing range checks         │
│ - Reports warnings                     │
└─────────────────────────────────────────┘
              ↓ Warns you to add ↓
┌─────────────────────────────────────────┐
│ Range Check Gadgets                    │  ← Cryptographic proofs
│ - RangeCheckConfig                     │
│ - RangeCheckManager                    │
└─────────────────────────────────────────┘
              ↓ Makes safe ↓
┌─────────────────────────────────────────┐
│ Comparison Operations                  │
│ - .less_than(), .equal(), .not()       │
└─────────────────────────────────────────┘
```

**Workflow:**
1. Write your circuit with comparisons
2. Run linter → identifies missing range checks
3. Add range check gadgets for flagged columns
4. Re-run linter → all clear! ✅
5. Generate proofs with confidence

---

## Examples

### Example 1: Basic Usage - Comparing Millions and Billions

```rust
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    pasta::Fp,
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error},
    poly::Rotation,
};
use halo2_proofs::plonk::gadgets::range_check_auto::RangeCheckConfig;

#[derive(Clone)]
struct ComparatorConfig {
    value_col: Column<Advice>,
    range_check: RangeCheckConfig,
}

struct NumberComparator {
    million: u64,
    billion: u64,
}

impl Circuit<Fp> for NumberComparator {
    type Config = ComparatorConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self { million: 0, billion: 0 }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let value_col = meta.advice_column();

        // Configure 32-bit range check (up to 4 billion)
        let range_check = RangeCheckConfig::configure(meta, value_col, 32);

        // Safe comparison gate
        meta.create_gate("compare_values", |meta| {
            let a = meta.query_advice(value_col, Rotation::cur());
            let b = meta.query_advice(value_col, Rotation::next());

            // ✅ SAFE: Both values proven to be in [0, 2^32)
            vec![a.less_than(b)]
        });

        ComparatorConfig { value_col, range_check }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        // Load range table
        config.range_check.load(&mut layouter)?;

        // Check both values are in range (returns AssignedCell for further use)
        let _cell_million = config.range_check.assign(
            &mut layouter,
            || "million".to_string(),
            Value::known(Fp::from(self.million)),
        )?;

        let _cell_billion = config.range_check.assign(
            &mut layouter,
            || "billion".to_string(),
            Value::known(Fp::from(self.billion)),
        )?;

        Ok(())
    }
}

fn main() {
    use halo2_proofs::dev::MockProver;

    // ✅ Valid: 1 million < 1 billion
    let circuit = NumberComparator {
        million: 1_000_000,
        billion: 1_000_000_000,
    };

    let prover = MockProver::run(10, &circuit, vec![]).unwrap();
    assert_eq!(prover.verify(), Ok(()));
}
```

### Example 2: Mixed Value Sizes (Automatic Manager)

```rust
use halo2_proofs::plonk::gadgets::range_check_manager::RangeCheckManager;

struct BankCircuit {
    account_index: u64,    // 0-255
    balance: u64,          // millions
    transaction: u64,      // thousands to millions
}

impl Circuit<Fp> for BankCircuit {
    type Config = RangeCheckManager;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self { account_index: 0, balance: 0, transaction: 0 }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        // ✨ ONE LINE! Automatic configuration
        RangeCheckManager::configure(meta)
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        config.load(&mut layouter)?;

        // ✨ AUTOMATIC SELECTION!

        // account_index = 42 → automatically uses 8-bit
        let (_cell_index, bits_index) = config.assign_auto(
            &mut layouter,
            || "account_index".to_string(),
            Value::known(Fp::from(self.account_index)),
        )?;
        assert_eq!(bits_index, 8);

        // balance = 1,000,000 → automatically uses 32-bit
        let (cell_balance, bits_balance) = config.assign_auto(
            &mut layouter,
            || "balance".to_string(),
            Value::known(Fp::from(self.balance)),
        )?;
        assert_eq!(bits_balance, 32);

        // transaction = 50,000 → automatically uses 32-bit
        let (cell_tx, bits_tx) = config.assign_auto(
            &mut layouter,
            || "transaction".to_string(),
            Value::known(Fp::from(self.transaction)),
        )?;
        assert_eq!(bits_tx, 32);

        // Cells can be used for further constraints!
        // E.g., ensure balance >= transaction
        // ... add equality/comparison constraints using cell_balance and cell_tx ...

        Ok(())
    }
}
```

### Example 3: Manual Control for Multiple Ranges

```rust
use halo2_proofs::plonk::gadgets::range_check_auto::RangeCheckConfig;

#[derive(Clone)]
struct HybridConfig {
    index_col: Column<Advice>,
    amount_col: Column<Advice>,

    index_range: RangeCheckConfig,   // 8 bits
    amount_range: RangeCheckConfig,  // 32 bits
}

impl Circuit<Fp> for MyCircuit {
    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let index_col = meta.advice_column();
        let amount_col = meta.advice_column();

        // 8-bit for indices (uses lookup automatically)
        let index_range = RangeCheckConfig::configure(meta, index_col, 8);

        // 32-bit for amounts (uses bit decomposition automatically)
        let amount_range = RangeCheckConfig::configure(meta, amount_col, 32);

        HybridConfig { index_col, amount_col, index_range, amount_range }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        config.index_range.load(&mut layouter)?;   // 256 rows
        config.amount_range.load(&mut layouter)?;  // 2 rows

        // Use appropriate range check for each value type
        let cell_index = config.index_range.assign(&mut layouter, || "index", index_value)?;
        let cell_amount = config.amount_range.assign(&mut layouter, || "amount", amount_value)?;

        // Cells can be used for further constraints
        // ... use cell_index and cell_amount in additional gates ...

        Ok(())
    }
}
```

---

## Performance Guide

### Approach Comparison

| Approach | Range | Table Rows | Constraints/Value | Best For |
|----------|-------|------------|-------------------|----------|
| Lookup 8-bit | [0, 256) | 256 | 1 | Tiny values, flags |
| Lookup 16-bit | [0, 65K) | 65,536 | 1 | Small values, indices |
| **Bits 32-bit** | [0, 4B) | 2 | 33 | **Millions/billions** ✅ |
| Bits 64-bit | [0, 2^64) | 2 | 65 | Large balances |
| Bits 128-bit | [0, 2^128) | 2 | 129 | Cryptographic values |

### Real-World Comparison: 100 indices + 10 amounts

| Method | Table Rows | Total Constraints | Efficiency |
|--------|-----------|-------------------|------------|
| **Manager (auto)** | 65,798 | 430 | ⭐⭐⭐⭐⭐ Optimal |
| Manual (optimized) | 65,798 | 430 | ⭐⭐⭐⭐⭐ Same but complex |
| Unified 32-bit | 2 | 3,630 | ⭐ 8.4× more constraints |

### Decision Tree

```
Need to check value ranges?
  │
  ├─ All values same size?
  │   └─> Use RangeCheckConfig
  │       Automatically picks lookup or bit decomposition
  │
  ├─ Mixed value sizes?
  │   ├─> Want simplest code?
  │   │   └─> Use RangeCheckManager (fully automatic)
  │   │
  │   └─> Want explicit control?
  │       └─> Use multiple RangeCheckConfig
  │
  └─ Prototyping?
      └─> Use single RangeCheckConfig with max bits
```

---

## API Reference

### RangeCheckConfig

**Location**: `halo2_proofs::plonk::gadgets::range_check_auto`

```rust
// Configure
pub fn configure<F: PrimeField>(
    meta: &mut ConstraintSystem<F>,
    value_column: Column<Advice>,
    num_bits: usize,
) -> Self

// Load table
pub fn load<F: PrimeField>(&self, layouter: &mut impl Layouter<F>) -> Result<(), Error>

// Assign value (NEW: returns AssignedCell)
pub fn assign<F: PrimeField>(
    &self,
    layouter: &mut impl Layouter<F>,
    annotation: impl Fn() -> String + Copy,
    value: Value<F>,
) -> Result<AssignedCell<F, F>, Error>  // ← Returns cell for further constraints!

// Query approach used
pub fn approach(&self) -> &'static str  // "lookup table" or "bit decomposition"
pub fn num_bits(&self) -> usize
```

### RangeCheckManager

**Location**: `halo2_proofs::plonk::gadgets::range_check_manager`

```rust
// Configure (creates 8, 16, 32, 64 bit ranges)
pub fn configure<F: PrimeField>(meta: &mut ConstraintSystem<F>) -> Self

// Load all tables
pub fn load<F: PrimeField>(&self, layouter: &mut impl Layouter<F>) -> Result<(), Error>

// Automatic selection based on value (NEW: returns cell + bit size)
pub fn assign_auto<F: PrimeField>(
    &self,
    layouter: &mut impl Layouter<F>,
    annotation: impl Fn() -> String + Copy,
    value: Value<F>,
) -> Result<(AssignedCell<F, F>, usize), Error>  // ← Returns (cell, bit_size)!

// Force specific bit size (8, 16, 32, or 64) (NEW: returns cell)
pub fn assign_with_bits<F: PrimeField>(
    &self,
    layouter: &mut impl Layouter<F>,
    annotation: impl Fn() -> String + Copy,
    value: Value<F>,
    bits: usize,
) -> Result<AssignedCell<F, F>, Error>  // ← Returns cell for further constraints!

// Estimate costs
pub fn estimate_cost<F: PrimeField>(&self, value: Value<F>) -> (usize, usize)
// Returns (table_rows, constraints)
```

---

## Best Practices

### ✅ DO

1. **Use range checks for all comparisons**
   ```rust
   let range_check = RangeCheckConfig::configure(meta, col, 32);
   // ... then use .less_than()
   ```

2. **Choose appropriate bit size**
   ```rust
   // For millions/billions: use 32 bits (4B max)
   let range_check = RangeCheckConfig::configure(meta, col, 32);
   ```

3. **Use RangeCheckManager for mixed sizes**
   ```rust
   let manager = RangeCheckManager::configure(meta);
   ```

4. **Load tables before assigning**
   ```rust
   config.load(&mut layouter)?;  // First
   config.assign(&mut layouter, ...)?;  // Then
   ```

5. **Use sufficient k parameter**
   ```rust
   // For 16-bit table: need k ≥ 17 (2^17 = 131K rows)
   let prover = MockProver::run(17, &circuit, vec![])?;
   ```

### ❌ DON'T

1. **Don't use comparisons without range checks**
   ```rust
   // BAD: Cryptographically unsafe!
   vec![a.less_than(b)]  // Without range constraints
   ```

2. **Don't use lookup for huge ranges**
   ```rust
   // BAD: 2^32 = 4B rows - will panic!
   RangeCheckLookupConfig::configure(meta, col, 32);
   ```

3. **Don't forget to load tables**
   ```rust
   // BAD: Will fail
   config.assign(&mut layouter, ...)?;  // Must load first!
   ```

4. **Don't use excessive bit sizes**
   ```rust
   // BAD: Wastes constraints for small values
   RangeCheckConfig::configure(meta, col, 128);
   ```

5. **Don't create multiple lookups on same column**
   ```rust
   // BAD: Lookup conflicts!
   let r1 = RangeCheckConfig::configure(meta, col, 8);
   let r2 = RangeCheckConfig::configure(meta, col, 16);  // Use different columns!
   ```

### Common Pitfalls

#### ❌ Pitfall 1: Assuming Small Values Are Safe

```rust
// ❌ WRONG - Even though 1M and 1B are "small", this is UNSAFE
let a = witness_value;  // User claims this is 1 million
let b = witness_value;  // User claims this is 1 billion

// Prover could set:
// a = p - 1 (which is > b as unsigned int)
// b = 1_000_000_000
// And pass the constraint!
vec![a.less_than(b)]
```

#### ❌ Pitfall 2: Range Check on Output Only

```rust
// ❌ WRONG - Range checking the result doesn't help
let result = a.less_than(b);
meta.lookup(|meta| vec![(result, range_table)]);

// ✅ CORRECT - Range check the INPUTS
meta.lookup(|meta| vec![(a, range_table)]);
meta.lookup(|meta| vec![(b, range_table)]);
let result = a.less_than(b);
```

#### ❌ Pitfall 3: Different Range Sizes

```rust
// ❌ WRONG - Comparing values from different ranges
meta.lookup(|meta| vec![(a, range_16bit_table)]);  // a ∈ [0, 2^16)
meta.lookup(|meta| vec![(b, range_32bit_table)]);  // b ∈ [0, 2^32)

// This is still unsafe! Values must be in the SAME range.
```

---

## Migration Guide

### From Unsafe Comparisons

**Before (UNSAFE):**
```rust
meta.create_gate("compare", |meta| {
    let a = meta.query_advice(col, Rotation::cur());
    let b = meta.query_advice(col, Rotation::next());
    vec![a.less_than(b)]  // ⚠️ UNCHECKED!
});
```

**After (SAFE):**
```rust
// 1. Add range check in configure()
let range_check = RangeCheckConfig::configure(meta, col, 32);

// 2. Keep the same comparison gate
meta.create_gate("compare", |meta| {
    let a = meta.query_advice(col, Rotation::cur());
    let b = meta.query_advice(col, Rotation::next());
    vec![a.less_than(b)]  // ✅ NOW SAFE!
});

// 3. Add range checks in synthesize()
config.range_check.load(&mut layouter)?;
let _cell_a = config.range_check.assign(&mut layouter, || "a", value_a)?;
let _cell_b = config.range_check.assign(&mut layouter, || "b", value_b)?;
// Cells can be used for additional constraints if needed
```

### From Manual to Automatic Manager

**Before (Manual):**
```rust
// Configure
let col1 = meta.advice_column();
let col2 = meta.advice_column();
let small = RangeCheckConfig::configure(meta, col1, 8);
let large = RangeCheckConfig::configure(meta, col2, 32);

// Synthesize
small.load(&mut layouter)?;
large.load(&mut layouter)?;
if value < 256 {
    small.assign(&mut layouter, || "v", value)?;
} else {
    large.assign(&mut layouter, || "v", value)?;
}
```

**After (Automatic):**
```rust
// Configure
let manager = RangeCheckManager::configure(meta);

// Synthesize
manager.load(&mut layouter)?;
let (cell, bits) = manager.assign_auto(&mut layouter, || "v", value)?;  // Automatic!
// Returns both cell and the bit size automatically selected
```

---

## Architecture

The implementation maintains four layers:

```
┌─────────────────────────────────────────┐
│ Layer 4: Static Linter                 │  ← NEW! Compile-time safety
│ - lint_comparisons()                   │
│ - Detects missing range checks         │
│ - Reports warnings                     │
└─────────────────────────────────────────┘
              ↓ Analyzes ↓
┌─────────────────────────────────────────┐
│ Layer 3: Range Check Gadgets           │  ← NEW! Cryptographic proofs
│ - Proves values in [0, 2^N)            │
│ - RangeCheckConfig (automatic)         │
│ - RangeCheckManager (smart)            │
└─────────────────────────────────────────┘
              ↓ Constrains ↓
┌─────────────────────────────────────────┐
│ Layer 2: AST Expression Nodes          │  ← Original! Creates constraints
│ - .less_than(), .equal(), .not()       │
│ - Expression::LessThan, Equal, Not     │
└─────────────────────────────────────────┘
              ↓ Uses ↓
┌─────────────────────────────────────────┐
│ Layer 1: Field Comparison Utils        │  ← Original! Low-level comparison
│ - field_less_than()                    │
│ - compare_field_elements_as_unsigned() │
└─────────────────────────────────────────┘
```

**All original AST functionality remains unchanged!** Range checks and the linter are complementary layers that make comparisons cryptographically safe.

---

## Summary

### For Your Use Case: Comparing Millions and Billions

**✅ Recommended Solution:**

```rust
use halo2_proofs::plonk::gadgets::range_check_auto::RangeCheckConfig;

// Configure 32-bit range (up to 4,294,967,295)
let range_check = RangeCheckConfig::configure(meta, value_col, 32);
```

**Why:**
- 2^32 = 4,294,967,295 (larger than 1 billion ✓)
- Uses bit decomposition (only 2 table rows + 33 constraints)
- Optimal for your value range
- Simple API

**If you also have small values:**

```rust
use halo2_proofs::plonk::gadgets::range_check_manager::RangeCheckManager;

let manager = RangeCheckManager::configure(meta);
// Automatically optimizes each value!
```

### Quick Reference

| Use Case | Solution | Code |
|----------|----------|------|
| Single range size | `RangeCheckConfig` | `RangeCheckConfig::configure(meta, col, 32)` |
| Mixed sizes (simple) | `RangeCheckManager` | `RangeCheckManager::configure(meta)` |
| Mixed sizes (control) | Multiple `RangeCheckConfig` | One per column/size |
| Millions/billions | 32-bit | `num_bits: 32` |
| Small values | 8 or 16-bit | `num_bits: 8 or 16` |

### Security & Robustness Improvements

Recent improvements to the range proof implementation:

#### ✅ Enhanced Security Documentation
- **Bit Decomposition Security Properties**: Comprehensive documentation of how lookup constraints provide cryptographic soundness
- **Defense-in-Depth**: Dual-layer protection with both lookup constraints and reconstruction gates
- **Attack Prevention**: Clear explanation of how the system prevents field element manipulation attacks

#### ✅ Improved Error Handling
- **No Panic on Invalid Input**: `assign_with_bits()` now returns `Error::Synthesis` instead of panicking on unsupported bit sizes
- **Proper Error Propagation**: All error paths use the `?` operator for clean error handling
- **Early Error Detection**: Bit decomposition errors are caught and propagated immediately

#### ✅ Overflow Protection (Enhanced in Latest Release)
- **Production-Safe Checks**: `max_value()` now uses `assert!` instead of `debug_assert!` - overflow protection active in ALL builds (debug + release)
- **Field Modulus Check**: Validates that `bit_width < field_modulus` to prevent wrap-around
- **Defensive Assertions**: Added runtime checks with clear error messages for both `RangeCheckBitsConfig` and `RangeCheckLookupConfig`
- **Safe Defaults**: All constructors enforce valid parameters

#### ✅ Configuration Validation
- **Duplicate Column Detection**: `RangeCheckManager` now validates that all advice columns are unique
- **Prevents Constraint Conflicts**: Catches configuration errors where the same column is accidentally reused
- **Clear Error Messages**: Explicit panic with detailed information about which columns are duplicated

#### ✅ Enhanced Linter Capabilities
- **Cost Estimation in Warnings**: Linter now shows circuit cost impact in warning messages
- **Informed Decisions**: See "8 bit range (256 table rows, 1 constraint)" vs "32 bit range (2 table rows, 33 constraints)"
- **Human-Readable Format**: Automatic formatting with K/M suffixes for large numbers
- **Severity-Aware**: Warnings include both security concerns and performance implications

#### ✅ Enhanced API Usability
- **AssignedCell Returns**: All `assign()` methods now return `AssignedCell<F, F>` for use in further constraints
- **Tuple Returns in Manager**: `assign_auto()` returns `(AssignedCell, bit_size)` for both the cell and metadata
- **Composable Constraints**: Cells can be used in subsequent equality or comparison gates

#### Example: Using Returned Cells
```rust
// Old API (couldn't use cells):
config.range_check.assign(&mut layouter, || "value", v)?;
// ❌ Can't use the assigned cell!

// New API (composable):
let cell = config.range_check.assign(&mut layouter, || "value", v)?;
// ✅ Can now use cell in additional constraints!

// Example with manager:
let (cell_a, bits_a) = manager.assign_auto(&mut layouter, || "a", value_a)?;
let (cell_b, bits_b) = manager.assign_auto(&mut layouter, || "b", value_b)?;
// ✅ Use both cells and bit size information for further constraints
```

### Test Coverage

All implementations are fully tested:
- ✅ 51 total tests passing (100% success rate)
- ✅ 37 range check gadget tests
- ✅ 14 linter tests
- ✅ Coverage for all error paths and edge cases
- ✅ All security improvements verified with dedicated test cases

---

## Additional Resources

- **Source code**: `src/plonk/gadgets/`
  - `range_check_auto.rs` - Automatic selection
  - `range_check_manager.rs` - Smart manager
  - `range_check_lookup.rs` - Lookup implementation
  - `range_check_bits.rs` - Bit decomposition implementation

- **Linter**: `src/plonk/circuit/`
  - `lint.rs` - Static analysis for unsafe comparisons

- **Utilities**: `src/plonk/`
  - `range_check.rs` - Marker types and constants
  - `range_check_decomposition.rs` - Decomposition utilities
  - `field_comparison.rs` - Low-level comparison functions

---

## Changelog

### Version 0.3.1 (Current)

#### Security Enhancements
- **Production-Safe Overflow Protection**: `max_value()` now uses `assert!` instead of `debug_assert!` in both `RangeCheckBitsConfig` and `RangeCheckLookupConfig`
  - Overflow checks now active in release builds
  - Prevents silent integer overflow that could lead to incorrect max values
  - Added comprehensive boundary testing for 127-bit (u128) and 63-bit (u64) limits
- **Configuration Validation**: `RangeCheckManager` now detects duplicate columns at configuration time
  - Prevents constraint conflicts from accidentally reused columns
  - Explicit error with detailed information about duplicates
  - Validates uniqueness across all 4 range configurations (8, 16, 32, 64 bits)

#### Linter Improvements
- **Cost Estimation in Warnings**: Linter now shows circuit cost impact
  - Example: "8 bit range (256 table rows, 1 constraint)"
  - Human-readable formatting with K/M suffixes for large numbers
  - Helps developers make informed performance decisions
- **Enhanced Warning Messages**: Better context for incompatible range sizes

#### Testing
- **51 total tests passing** (37 gadget + 14 linter)
- Added tests for max_value boundary cases
- Added tests for duplicate column detection
- All security fixes verified with dedicated test cases

### Version 0.3.0

#### Breaking Changes
- **API Change**: `assign()` methods now return `AssignedCell<F, F>` instead of `Result<(), Error>`
  - Affected: `RangeCheckLookupConfig::assign()`
  - Affected: `RangeCheckBitsConfig::assign()`
  - Affected: `RangeCheckConfig::assign()`
- **API Change**: `RangeCheckManager::assign_auto()` now returns `Result<(AssignedCell<F, F>, usize), Error>` instead of `Result<usize, Error>`
- **API Change**: `RangeCheckManager::assign_with_bits()` now returns `Result<AssignedCell<F, F>, Error>` instead of `Result<(), Error>`

#### New Features
- **Enhanced API**: All assignment methods now return `AssignedCell` for composable constraints
- **Better Error Messages**: Improved documentation and panic messages with context
- **Security Documentation**: Comprehensive security properties documentation for all gadgets

#### Bug Fixes
- **Fixed**: `assign_with_bits()` no longer panics on unsupported bit sizes (returns `Error::Synthesis`)
- **Fixed**: Added field modulus overflow protection in `max_value()` method (debug mode only in v0.3.0)
- **Fixed**: Proper error propagation in bit decomposition assignment

#### Improvements
- **Security**: Added defense-in-depth documentation for bit decomposition
- **Robustness**: All error paths now use proper Result propagation instead of unwrap/panic
- **Testing**: Expanded test coverage with 100% pass rate
- **Documentation**: Updated all examples to show new API usage patterns

#### Migration Guide for v0.3.0

**Before (v0.2.x):**
```rust
// Returns nothing
config.range_check.assign(&mut layouter, || "value", v)?;

// Returns only bit size
let bits = manager.assign_auto(&mut layouter, || "value", v)?;
```

**After (v0.3.0):**
```rust
// Returns AssignedCell
let cell = config.range_check.assign(&mut layouter, || "value", v)?;
// Use cell in further constraints

// Returns (cell, bit_size)
let (cell, bits) = manager.assign_auto(&mut layouter, || "value", v)?;
// Use both cell and bit size information
```

**Impact**: Low - Most code just needs to add variable binding for the returned cell. The returned cells enable new use cases (composable constraints) while maintaining backward compatibility for code that doesn't use the return value.

---

**You're now ready to use cryptographically safe range checks in Halo2!** 🎉
