# Range Check Public API Reference

Complete reference for all public APIs in the range check gadget system.

**Quick Links:**
- [Quick Start](RANGE_CHECK_QUICKSTART.md) - Get started in 5 minutes
- [Complete Guide](RANGE_CHECK_OVERVIEW.md) - In-depth documentation
- [Changelog](CHANGELOG.md) - Version history

---

## Module Overview

```rust
halo2_proofs::plonk::gadgets
├── range_check_manager::RangeCheckManager      // Auto-selecting multi-range manager
├── range_check_auto::RangeCheckConfig          // Auto-selecting single range
├── range_check_lookup::RangeCheckLookupConfig  // Lookup table (≤2^16)
├── range_check_bits::RangeCheckBitsConfig      // Bit decomposition (>2^16)
├── range_checked::RangeChecked<F, BITS>        // Type-safe wrapper
├── range_check_strategy::RangeCheckStrategy    // Strategy selection (v0.4.0)
└── comparison::{ComparisonConfig, ComparisonChip} // Comparison gadgets (v0.4.0)
```

---

## 1. RangeCheckManager

**Path:** `halo2_proofs::plonk::gadgets::range_check_manager::RangeCheckManager`

Manages four pre-configured range checks (8, 16, 32, 64 bits) and automatically selects the optimal one for each value during assignment. The threshold parameter controls whether each range uses lookup tables or bit decomposition.

### Configuration

```rust
pub fn configure<F: PrimeField>(meta: &mut ConstraintSystem<F>) -> Self
```

Creates manager with all standard ranges (8, 16, 32, 64 bits) using default threshold (16 bits).

**Example:**
```rust
let manager = RangeCheckManager::configure(meta);
```

#### `configure_with_threshold` - Custom Threshold (v0.4.0)

```rust
pub fn configure_with_threshold<F: PrimeField>(
    meta: &mut ConstraintSystem<F>,
    threshold: usize,
) -> Self
```

Creates manager with custom threshold for lookup vs bit decomposition decision.

**Threshold values:**
- `0` = Always use bit decomposition (smallest proofs)
- `16` = Balanced (default)
- `20` = Prefer lookup tables (fastest proving)

**Example:**
```rust
// For blockchain (minimal proof size)
let manager = RangeCheckManager::configure_with_threshold(meta, 0);

// For speed (faster proving)
let manager = RangeCheckManager::configure_with_threshold(meta, 20);
```

### Table Loading

```rust
pub fn load<F: PrimeField>(&self, layouter: &mut impl Layouter<F>) -> Result<(), Error>
```

Loads all lookup tables (8, 16, 32, 64-bit). **Must be called once before `assign()`**.

**Example:**
```rust
manager.load(&mut layouter)?;
```

#### `load_up_to` - Selective Loading (v0.4.0)

```rust
pub fn load_up_to<F: PrimeField>(
    &self,
    layouter: &mut impl Layouter<F>,
    max_bits: usize,
) -> Result<(), Error>
```

Loads only tables up to specified bit size. **Optimization** for circuits with known maximum value size.

**Performance Impact:**

| max_bits | Tables Loaded | Total Rows | k_min |
|----------|---------------|------------|-------|
| 8        | 8-bit         | 256        | 8     |
| 16       | 8, 16-bit     | 65,792     | 17    |
| 32       | 8, 16, 32-bit | 65,794     | 17    |
| 64       | All 4         | 65,796     | 17    |

**Example:**
```rust
// Circuit only uses 8-bit values - huge savings!
manager.load_up_to(&mut layouter, 8)?;  // k=8 instead of k=17
```

### Assignment Methods

#### `assign_auto` - Automatic Range Selection

```rust
pub fn assign_auto<F: PrimeField>(
    &self,
    layouter: &mut impl Layouter<F>,
    annotation: impl Fn() -> String + Copy,
    value: Value<F>,
) -> Result<(AssignedCell<F, F>, usize), Error>
```

Automatically selects optimal range check based on value.

**Returns:** `(assigned_cell, bit_size)` where `bit_size` is 8, 16, 32, or 64.

**Default for Unknown Values:** 32-bit (balanced choice)

**Example:**
```rust
let (cell, bits) = manager.assign_auto(&mut layouter, || "value", Value::known(F::from(1000)))?;
assert_eq!(bits, 16);  // Automatically selected 16-bit
```

#### `assign_auto_with_hint` - With Hint for Unknown Values

```rust
pub fn assign_auto_with_hint<F: PrimeField>(
    &self,
    layouter: &mut impl Layouter<F>,
    annotation: impl Fn() -> String + Copy,
    value: Value<F>,
    expected_bits_hint: Option<usize>,
) -> Result<(AssignedCell<F, F>, usize), Error>
```

Like `assign_auto()` but accepts hint for unknown values.

**Example:**
```rust
// With hint for key generation
let (cell, bits) = manager.assign_auto_with_hint(
    &mut layouter,
    || "unknown",
    Value::unknown(),
    Some(16),  // Hint: expect 16-bit
)?;
assert_eq!(bits, 16);
```

#### `assign_with_bits` - Explicit Range Selection

```rust
pub fn assign_with_bits<F: PrimeField>(
    &self,
    layouter: &mut impl Layouter<F>,
    annotation: impl Fn() -> String + Copy,
    value: Value<F>,
    bits: usize,
) -> Result<AssignedCell<F, F>, Error>
```

Forces specific range check (must be 8, 16, 32, or 64).

**Example:**
```rust
// Force 32-bit even for small value
let cell = manager.assign_with_bits(&mut layouter, || "val", Value::known(F::from(100)), 32)?;
```

### Public Fields

```rust
pub col_8bit: Column<Advice>
pub col_16bit: Column<Advice>
pub col_32bit: Column<Advice>
pub col_64bit: Column<Advice>
```

Advice columns for each range size.

---

## 2. RangeCheckConfig (Auto)

**Path:** `halo2_proofs::plonk::gadgets::range_check_auto::RangeCheckConfig`

Automatically chooses between lookup and bit decomposition for a single range size.

### Configuration

```rust
pub fn configure<F: PrimeField>(
    meta: &mut ConstraintSystem<F>,
    value_column: Column<Advice>,
    num_bits: usize,
) -> Self
```

Auto-selects best approach using default threshold (16 bits).

**Example:**
```rust
let config = RangeCheckConfig::configure(meta, col, 32);  // Uses bit decomposition
```

#### `configure_with_threshold` - Custom Threshold

```rust
pub fn configure_with_threshold<F: PrimeField>(
    meta: &mut ConstraintSystem<F>,
    value_column: Column<Advice>,
    num_bits: usize,
    threshold: usize,
) -> Self
```

Custom threshold for lookup vs bit decomposition decision.

**Example:**
```rust
// Use lookup for up to 12 bits instead of 16
let config = RangeCheckConfig::configure_with_threshold(meta, col, 16, 12);
```

### Methods

```rust
pub fn load<F: PrimeField>(&self, layouter: &mut impl Layouter<F>) -> Result<(), Error>
pub fn assign<F: PrimeField>(...) -> Result<AssignedCell<F, F>, Error>
pub fn approach(&self) -> &'static str  // Returns "lookup table" or "bit decomposition"
pub fn num_bits(&self) -> usize
```

### Helper Functions

```rust
pub fn recommend_approach(num_bits: usize) -> &'static str
pub fn recommend_approach_with_threshold(num_bits: usize, threshold: usize) -> &'static str
```

Returns recommendation string for documentation/planning.

**Example:**
```rust
println!("{}", recommend_approach(32));  // "bit decomposition (exceeds threshold)"
```

---

## 3. RangeCheckLookupConfig

**Path:** `halo2_proofs::plonk::gadgets::range_check_lookup::RangeCheckLookupConfig`

Lookup table-based range check. Best for small ranges (≤ 2^16).

### Configuration

```rust
pub fn configure<F: PrimeField>(
    meta: &mut ConstraintSystem<F>,
    value_column: Column<Advice>,
    num_bits: usize,
) -> Self
```

**Limits:** `num_bits ≤ 20` (max 1M rows)

**Example:**
```rust
let config = RangeCheckLookupConfig::configure(meta, col, 16);  // 16-bit range
```

### Methods

```rust
pub fn load<F: PrimeField>(&self, layouter: &mut impl Layouter<F>) -> Result<(), Error>
pub fn assign<F: PrimeField>(...) -> Result<AssignedCell<F, F>, Error>
pub fn assign_checked<F: PrimeField, const BITS: usize>(...) -> Result<RangeChecked<F, BITS>, Error>
pub fn max_value(&self) -> u64
```

### Public Fields

```rust
pub value_column: Column<Advice>
pub range_table: TableColumn
pub num_bits: usize
```

---

## 4. RangeCheckBitsConfig

**Path:** `halo2_proofs::plonk::gadgets::range_check_bits::RangeCheckBitsConfig`

Bit decomposition-based range check. Best for large ranges (> 2^16).

### Configuration

```rust
pub fn configure<F: PrimeField>(
    meta: &mut ConstraintSystem<F>,
    value_column: Column<Advice>,
    num_bits: usize,
) -> Self
```

**Example:**
```rust
let config = RangeCheckBitsConfig::configure(meta, col, 64);  // 64-bit range
```

### Methods

```rust
pub fn load<F: PrimeField>(&self, layouter: &mut impl Layouter<F>) -> Result<(), Error>
pub fn assign<F: PrimeField>(...) -> Result<AssignedCell<F, F>, Error>
pub fn assign_checked<F: PrimeField, const BITS: usize>(...) -> Result<RangeChecked<F, BITS>, Error>
pub fn max_value(&self) -> u128
```

### Utility Functions

#### `decompose_value` - Public Bit Decomposition

```rust
pub fn decompose_value<F: PrimeField>(value: &F, num_bits: usize) -> Result<Vec<bool>, Error>
```

Safely decomposes a value into bits with truncation checking.

**Returns:** `Vec<bool>` (LSB first) or `Error::Synthesis` if truncation detected.

**Example:**
```rust
let bits = RangeCheckBitsConfig::decompose_value(&F::from(255u64), 8)?;
// bits = [true, true, true, true, true, true, true, true]
```

⚠️ **Security Note:** Always active truncation check (not just debug mode).

### Public Fields

```rust
pub value_column: Column<Advice>
pub bit_columns: Vec<Column<Advice>>
pub reconstruct_selector: Selector
pub bit_table: TableColumn
pub num_bits: usize
```

---

## 5. RangeChecked<F, BITS>

**Path:** `halo2_proofs::plonk::gadgets::range_checked::RangeChecked<F, BITS>`

Type-safe wrapper that proves a value has been range-checked.

### Construction

**Private** - Can only be created via range check gadgets:
```rust
let checked: RangeChecked<F, 16> = config.assign_checked(&mut layouter, || "val", value)?;
```

### Methods

#### Accessors

```rust
pub fn cell(&self) -> &AssignedCell<F, F>
pub fn value(&self) -> Value<F>
pub fn num_bits(&self) -> usize
pub fn max_value_u64() -> u64  // Panics if BITS >= 64
```

#### Witness-Only Comparisons

⚠️ **Warning:** These do NOT add constraints!

```rust
pub fn is_less_than_witness(&self, other: &Self) -> Value<bool>
pub fn is_equal_witness(&self, other: &Self) -> Value<bool>
```

Use only for witness generation. For actual constraints, use comparison gadgets.

#### Type Conversions

##### `widen` - Zero-Cost Widening

```rust
pub fn widen<const TO_BITS: usize>(self) -> RangeChecked<F, TO_BITS>
```

Widens range without additional constraints (TO_BITS ≥ BITS).

**Example:**
```rust
let val_8bit: RangeChecked<F, 8> = /* ... */;
let val_16bit: RangeChecked<F, 16> = val_8bit.widen();  // Free!
```

##### `narrow` - Adds Constraint

```rust
pub fn narrow<const TO_BITS: usize>(
    self,
    config: &impl RangeCheckAssignable<F>,
    layouter: &mut impl Layouter<F>,
) -> Result<RangeChecked<F, TO_BITS>, Error>
```

Narrows range by adding new range check (TO_BITS < BITS).

**Example:**
```rust
let val_32bit: RangeChecked<F, 32> = /* ... */;
let val_8bit: RangeChecked<F, 8> = val_32bit.narrow(&config_8bit, &mut layouter)?;
```

---

## 6. RangeCheckAssignable Trait

**Path:** `halo2_proofs::plonk::gadgets::range_checked::RangeCheckAssignable<F>`

Trait for configs that support type-safe narrowing.

### Implementation

Implemented by:
- `RangeCheckLookupConfig`
- `RangeCheckBitsConfig`

### Method

```rust
fn assign_checked<const BITS: usize>(
    &self,
    layouter: &mut impl Layouter<F>,
    annotation: impl Fn() -> String + Copy,
    value: Value<F>,
) -> Result<RangeChecked<F, BITS>, Error>
```

---

## 7. RangeCheckStrategy (v0.4.0)

**Path:** `halo2_proofs::plonk::gadgets::range_check_strategy::RangeCheckStrategy`

Strategy enum for choosing between lookup tables and bit decomposition based on application requirements.

### Variants

```rust
pub enum RangeCheckStrategy {
    AutoOptimal,   // Balanced (lookup ≤16 bits)
    PreferLookup,  // Fast proving (lookup ≤20 bits)
    PreferBits,    // Small proofs (always bits)
    ForceLookup,   // Always lookup (panics >20 bits)
    ForceBits,     // Always bits (minimal proof size)
}
```

### Methods

```rust
pub fn threshold(&self) -> usize
pub fn allows_bits_fallback(&self) -> bool
pub fn description(&self) -> &'static str
pub fn from_str(s: &str) -> Result<Self, String>
```

### Usage

```rust
use halo2_proofs::plonk::gadgets::range_check_strategy::RangeCheckStrategy;

// For blockchain (minimal proof size)
let strategy = RangeCheckStrategy::PreferBits;
let threshold = strategy.threshold();  // 0
let manager = RangeCheckManager::configure_with_threshold(meta, threshold);

// For speed-critical applications
let strategy = RangeCheckStrategy::PreferLookup;
let threshold = strategy.threshold();  // 20

// From CLI argument
let strategy = RangeCheckStrategy::from_str("small")?;  // PreferBits
```

**Performance Comparison:**

| Strategy | Proof Size | Prover Time | Use Case |
|----------|-----------|-------------|----------|
| AutoOptimal | Medium | Medium | Balanced (default) |
| PreferLookup | Large | Fast | Speed-critical apps |
| PreferBits | Small | Slow | Blockchain/on-chain |
| ForceLookup | Largest | Fastest | Small ranges only |
| ForceBits | Smallest | Slowest | Minimal proof size |

---

## 8. Comparison Gadgets (v0.4.0)

**Path:** `halo2_proofs::plonk::gadgets::comparison::{ComparisonConfig, ComparisonChip}`

Zero-knowledge comparison operations using range checks and is_zero gadget.

### ComparisonConfig

```rust
pub struct ComparisonConfig {
    pub advice: [Column<Advice>; 3],
    pub s_is_zero: Selector,
    pub range_check: RangeCheckManager,
}
```

#### Configuration

```rust
pub fn configure<F: PrimeField>(
    meta: &mut ConstraintSystem<F>,
    range_check: RangeCheckManager,
) -> Self
```

**Example:**
```rust
let range_check = RangeCheckManager::configure(meta);
let comparison = ComparisonConfig::configure(meta, range_check);
```

### ComparisonChip

```rust
pub struct ComparisonChip {
    config: ComparisonConfig,
}
```

#### Methods

##### `is_zero` - Zero Check

```rust
pub fn is_zero<F: PrimeField>(
    &self,
    layouter: impl Layouter<F>,
    value: &AssignedCell<F, F>,
) -> Result<AssignedCell<F, F>, Error>
```

Returns 1 if value == 0, otherwise 0.

##### `is_equal` - Equality Check

```rust
pub fn is_equal<F: PrimeField>(
    &self,
    layouter: impl Layouter<F>,
    a: &AssignedCell<F, F>,
    b: &AssignedCell<F, F>,
) -> Result<AssignedCell<F, F>, Error>
```

Returns 1 if a == b, otherwise 0.

##### `is_not_equal` - Inequality Check

```rust
pub fn is_not_equal<F: PrimeField>(
    &self,
    layouter: impl Layouter<F>,
    a: &AssignedCell<F, F>,
    b: &AssignedCell<F, F>,
) -> Result<AssignedCell<F, F>, Error>
```

Returns 1 if a != b, otherwise 0.

##### `is_greater` - Greater Than Check

```rust
pub fn is_greater<F: PrimeField>(
    &self,
    layouter: impl Layouter<F>,
    a: &AssignedCell<F, F>,
    b: &AssignedCell<F, F>,
    bits: usize,
) -> Result<AssignedCell<F, F>, Error>
```

Returns 1 if a > b, otherwise 0. **Both values must be in [0, 2^bits).**

##### `is_greater_or_equal` - Greater or Equal Check

```rust
pub fn is_greater_or_equal<F: PrimeField>(
    &self,
    layouter: impl Layouter<F>,
    a: &AssignedCell<F, F>,
    b: &AssignedCell<F, F>,
    bits: usize,
) -> Result<AssignedCell<F, F>, Error>
```

Returns 1 if a >= b, otherwise 0.

##### `is_less` - Less Than Check

```rust
pub fn is_less<F: PrimeField>(
    &self,
    layouter: impl Layouter<F>,
    a: &AssignedCell<F, F>,
    b: &AssignedCell<F, F>,
    bits: usize,
) -> Result<AssignedCell<F, F>, Error>
```

Returns 1 if a < b, otherwise 0. (Internally swaps and calls `is_greater`)

##### `is_less_or_equal` - Less or Equal Check

```rust
pub fn is_less_or_equal<F: PrimeField>(
    &self,
    layouter: impl Layouter<F>,
    a: &AssignedCell<F, F>,
    b: &AssignedCell<F, F>,
    bits: usize,
) -> Result<AssignedCell<F, F>, Error>
```

Returns 1 if a <= b, otherwise 0.

### Complete Example

```rust
use halo2_proofs::plonk::gadgets::{
    comparison::{ComparisonConfig, ComparisonChip},
    range_check_manager::RangeCheckManager,
};

// Configure
let range_check = RangeCheckManager::configure(meta);
let comparison = ComparisonConfig::configure(meta, range_check.clone());

// In synthesize
config.range_check.load(&mut layouter)?;

let chip = ComparisonChip::new(config.comparison);

// Assign values (must be range-checked first)
let a = /* assign value a */;
let b = /* assign value b */;

// Compare
let is_equal = chip.is_equal(layouter.namespace(|| "a==b"), &a, &b)?;
let is_greater = chip.is_greater(layouter.namespace(|| "a>b"), &a, &b, 32)?;
```

**Important:** Ordering comparisons (>, <, >=, <=) require both values to be in [0, 2^bits). The range checks are performed internally.

---

## Common Patterns

### Pattern 1: Single Range Size

```rust
// All values are 16-bit
let config = RangeCheckLookupConfig::configure(meta, col, 16);
config.load(&mut layouter)?;

let cell1 = config.assign(&mut layouter, || "val1", value1)?;
let cell2 = config.assign(&mut layouter, || "val2", value2)?;
```

### Pattern 2: Mixed Range Sizes

```rust
// Multiple value sizes
let manager = RangeCheckManager::configure(meta);
manager.load(&mut layouter)?;

let (cell1, bits1) = manager.assign_auto(&mut layouter, || "small", small_value)?;
let (cell2, bits2) = manager.assign_auto(&mut layouter, || "large", large_value)?;
```

### Pattern 3: Type-Safe Comparisons

```rust
// With type-level guarantees
let a: RangeChecked<F, 16> = config.assign_checked(&mut layouter, || "a", value_a)?;
let b: RangeChecked<F, 16> = config.assign_checked(&mut layouter, || "b", value_b)?;

// Type system ensures same bit size
let witness_result = a.is_less_than_witness(&b);
```

### Pattern 4: Narrowing/Widening

```rust
// Start with 32-bit
let val_32: RangeChecked<F, 32> = config_32.assign_checked(&mut layouter, || "val", value)?;

// Widen to 64-bit (free)
let val_64: RangeChecked<F, 64> = val_32.clone().widen();

// Narrow to 8-bit (adds constraint)
let val_8: RangeChecked<F, 8> = val_32.narrow(&config_8, &mut layouter)?;
```

---

## Error Handling

### Panics (Configuration Time)

- `num_bits >= F::NUM_BITS` - Would cause wrap-around
- `num_bits > 20` (lookup) - Table too large
- `threshold > 20` (auto) - Threshold too high
- Unsupported bit size (manager) - Not in {8, 16, 32, 64}

### Panics (Synthesis Time)

- `.load()` not called before `.assign()` - **All builds**
- `.load()` called twice - **All builds**
- Hint > 64 bits (manager) - Exceeds max

### Errors (Synthesis Time)

- `Error::Synthesis` - Value truncation detected
- `Error::Synthesis` - Value doesn't fit in range

---

## Performance Guidelines

### Lookup vs Bit Decomposition

| Approach | Table Size | Constraints | Best For |
|----------|-----------|-------------|----------|
| Lookup 8-bit | 256 rows | 1 | Bytes, indices |
| Lookup 16-bit | 65K rows | 1 | Amounts, offsets |
| Bits 32-bit | 2 rows | 33 | Large integers |
| Bits 64-bit | 2 rows | 65 | u64 values |

### Optimization Tips

1. **Reuse tables** - Load once, use many times
2. **Match bit sizes** - Avoid unnecessary narrowing
3. **Use hints** - For unknown values during key generation
4. **Batch checks** - Manager auto-optimizes multiple ranges
5. **Consider threshold** - Adjust for your circuit's profile

---

## Version History

- **v0.4.0** (2025-10-12) - Added `RangeCheckStrategy`, `ComparisonConfig/Chip`, `configure_with_threshold()`, `load_up_to()`, proof size optimization
- **v0.3.0** - Added `RangeChecked` type, composable cells, narrowing/widening
- **v0.2.0** - Added `RangeCheckManager`, auto-selection
- **v0.1.0** - Initial release with lookup and bit decomposition

**See:** [CHANGELOG.md](CHANGELOG.md) for complete history.

---

## See Also

- **[QUICKSTART.md](RANGE_CHECK_QUICKSTART.md)** - 5-minute introduction
- **[RANGE_CHECK_OVERVIEW.md](RANGE_CHECK_OVERVIEW.md)** - Complete guide with internals
- **[CHANGELOG.md](CHANGELOG.md)** - Version history and migration guides

**Questions?** Check the [Common Pitfalls](RANGE_CHECK_QUICKSTART.md#common-pitfalls) section.