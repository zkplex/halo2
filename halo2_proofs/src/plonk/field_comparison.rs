//! Utilities for comparing field elements as unsigned integers.
//!
//! This module provides functions to compare field elements by treating them
//! as unsigned integers in their canonical representation [0, p), where p is
//! the field modulus.
//!
//! # Important Note
//!
//! These comparisons are NOT field arithmetic comparisons. They compare the
//! canonical little-endian byte representation of field elements as if they
//! were unsigned integers.

use ff::PrimeField;
use std::cmp::Ordering;

/// Compares two field elements as unsigned integers using their canonical
/// little-endian byte representation.
///
/// This function treats field elements as unsigned integers in the range [0, p),
/// where p is the field modulus. The comparison is lexicographic on the canonical
/// byte representation.
///
/// # Performance
///
/// This function includes fast-path optimizations for common cases (equality check)
/// and is marked for inlining in hot paths.
///
/// # Arguments
///
/// * `a` - First field element to compare
/// * `b` - Second field element to compare
///
/// # Returns
///
/// * `Ordering::Less` if a < b (as unsigned integers)
/// * `Ordering::Equal` if a == b
/// * `Ordering::Greater` if a > b (as unsigned integers)
#[inline]
pub fn compare_field_elements<F: PrimeField>(a: &F, b: &F) -> Ordering {
    // Fast path: check equality first (most common case in constraints)
    if a == b {
        return Ordering::Equal;
    }

    let a_repr = a.to_repr();
    let b_repr = b.to_repr();
    let a_bytes = a_repr.as_ref();
    let b_bytes = b_repr.as_ref();

    // For same field type, lengths are always equal
    debug_assert_eq!(
        a_bytes.len(),
        b_bytes.len(),
        "Field representations must have equal length"
    );

    // Compare bytes from most significant to least significant
    // (little-endian representation, so we iterate backwards)
    for i in (0..a_bytes.len()).rev() {
        match a_bytes[i].cmp(&b_bytes[i]) {
            Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }

    Ordering::Equal
}

/// Returns F::ONE if a < b (as unsigned integers), F::ZERO otherwise.
///
/// This function is used in constraint evaluation to implement the LessThan
/// operation for field elements.
///
/// # Performance
///
/// Includes fast-path optimizations for common cases.
#[inline]
pub fn field_less_than<F: PrimeField>(a: &F, b: &F) -> F {
    // Fast path: if equal, definitely not less than
    if a == b {
        return F::ZERO;
    }

    match compare_field_elements(a, b) {
        Ordering::Less => F::ONE,
        _ => F::ZERO,
    }
}

/// Returns F::ONE if a == b, F::ZERO otherwise.
///
/// This function is used in constraint evaluation to implement the Equal
/// operation for field elements.
#[inline]
pub fn field_equal<F: PrimeField>(a: &F, b: &F) -> F {
    if a == b {
        F::ONE
    } else {
        F::ZERO
    }
}

/// Returns F::ONE if a == F::ZERO, F::ZERO otherwise.
///
/// This function is used in constraint evaluation to implement the Not
/// operation for field elements (treating them as boolean values where
/// F::ZERO represents false and any non-zero value represents true).
#[inline]
pub fn field_not<F: PrimeField>(a: &F) -> F {
    if *a == F::ZERO {
        F::ONE
    } else {
        F::ZERO
    }
}

/// Returns F::ONE if a <= b (as unsigned integers), F::ZERO otherwise.
///
/// This is equivalent to `a < b OR a == b`, but optimized for the common case.
///
/// # Performance
///
/// Includes fast-path optimizations for equality.
#[inline]
#[allow(dead_code)]
pub fn field_less_than_or_equal<F: PrimeField>(a: &F, b: &F) -> F {
    // Fast path: if equal, return true
    if a == b {
        return F::ONE;
    }

    match compare_field_elements(a, b) {
        Ordering::Less | Ordering::Equal => F::ONE,
        Ordering::Greater => F::ZERO,
    }
}

/// Returns F::ONE if a > b (as unsigned integers), F::ZERO otherwise.
///
/// This is the inverse of `field_less_than_or_equal`.
///
/// # Performance
///
/// Includes fast-path optimizations for equality.
#[inline]
#[allow(dead_code)]
pub fn field_greater_than<F: PrimeField>(a: &F, b: &F) -> F {
    // Fast path: if equal, return false
    if a == b {
        return F::ZERO;
    }

    match compare_field_elements(a, b) {
        Ordering::Greater => F::ONE,
        _ => F::ZERO,
    }
}

/// Returns F::ONE if a >= b (as unsigned integers), F::ZERO otherwise.
///
/// This is equivalent to `a > b OR a == b`, but optimized for the common case.
///
/// # Performance
///
/// Includes fast-path optimizations for equality.
#[inline]
#[allow(dead_code)]
pub fn field_greater_than_or_equal<F: PrimeField>(a: &F, b: &F) -> F {
    // Fast path: if equal, return true
    if a == b {
        return F::ONE;
    }

    match compare_field_elements(a, b) {
        Ordering::Greater | Ordering::Equal => F::ONE,
        Ordering::Less => F::ZERO,
    }
}

/// Returns F::ONE if min <= value <= max (as unsigned integers), F::ZERO otherwise.
///
/// This is a common pattern for range checks and is optimized to minimize
/// the number of comparisons.
///
/// # Performance
///
/// This function performs at most 2 comparisons and includes fast-path
/// optimizations for boundary cases.
///
/// # Example
///
/// ```ignore
/// use halo2_proofs::plonk::field_comparison::field_in_range;
/// use pasta_curves::pallas::Base;
///
/// let value = Base::from(50);
/// let min = Base::from(10);
/// let max = Base::from(100);
///
/// assert_eq!(field_in_range(&value, &min, &max), Base::ONE);
/// ```
#[inline]
#[allow(dead_code)]
pub fn field_in_range<F: PrimeField>(value: &F, min: &F, max: &F) -> F {
    // Fast path: check boundaries
    if value == min || value == max {
        return F::ONE;
    }

    // Check if min <= value <= max
    let above_min = matches!(
        compare_field_elements(value, min),
        Ordering::Greater | Ordering::Equal
    );
    let below_max = matches!(
        compare_field_elements(value, max),
        Ordering::Less | Ordering::Equal
    );

    if above_min && below_max {
        F::ONE
    } else {
        F::ZERO
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff::Field;
    use pasta_curves::pallas::Base;
    use std::cmp::Ordering;

    #[test]
    fn test_compare_field_elements_less() {
        let a = Base::from(100);
        let b = Base::from(200);
        assert_eq!(compare_field_elements(&a, &b), Ordering::Less);
    }

    #[test]
    fn test_compare_field_elements_equal() {
        let a = Base::from(100);
        let b = Base::from(100);
        assert_eq!(compare_field_elements(&a, &b), Ordering::Equal);
    }

    #[test]
    fn test_compare_field_elements_greater() {
        let a = Base::from(200);
        let b = Base::from(100);
        assert_eq!(compare_field_elements(&a, &b), Ordering::Greater);
    }

    #[test]
    fn test_field_less_than() {
        let a = Base::from(100);
        let b = Base::from(200);
        assert_eq!(field_less_than(&a, &b), Base::ONE);
        assert_eq!(field_less_than(&b, &a), Base::ZERO);
        assert_eq!(field_less_than(&a, &a), Base::ZERO);
    }

    #[test]
    fn test_field_equal() {
        let a = Base::from(100);
        let b = Base::from(100);
        let c = Base::from(200);
        assert_eq!(field_equal(&a, &b), Base::ONE);
        assert_eq!(field_equal(&a, &c), Base::ZERO);
    }

    #[test]
    fn test_field_not() {
        let zero = Base::ZERO;
        let one = Base::ONE;
        assert_eq!(field_not(&zero), Base::ONE);
        assert_eq!(field_not(&one), Base::ZERO);
    }

    // Property-based tests
    #[test]
    fn test_comparison_transitivity() {
        // If a < b and b < c, then a < c
        let a = Base::from(10);
        let b = Base::from(20);
        let c = Base::from(30);

        assert_eq!(compare_field_elements(&a, &b), Ordering::Less);
        assert_eq!(compare_field_elements(&b, &c), Ordering::Less);
        assert_eq!(compare_field_elements(&a, &c), Ordering::Less);
    }

    #[test]
    fn test_comparison_reflexivity() {
        // For all x: x == x
        let values = [0u64, 1, 100, u64::MAX / 2, u64::MAX];
        for &val in &values {
            let x = Base::from(val);
            assert_eq!(compare_field_elements(&x, &x), Ordering::Equal);
            assert_eq!(field_equal(&x, &x), Base::ONE);
        }
    }

    #[test]
    fn test_comparison_antisymmetry() {
        // If a < b, then b > a
        let a = Base::from(100);
        let b = Base::from(200);

        assert_eq!(compare_field_elements(&a, &b), Ordering::Less);
        assert_eq!(compare_field_elements(&b, &a), Ordering::Greater);
    }

    #[test]
    fn test_less_than_consistency() {
        // field_less_than should be consistent with compare_field_elements
        let test_pairs = [
            (10u64, 20u64),
            (0, 1),
            (100, 100),
            (u64::MAX, 0),
        ];

        for &(a_val, b_val) in &test_pairs {
            let a = Base::from(a_val);
            let b = Base::from(b_val);

            let cmp_result = compare_field_elements(&a, &b);
            let lt_result = field_less_than(&a, &b);

            let expected = if matches!(cmp_result, Ordering::Less) {
                Base::ONE
            } else {
                Base::ZERO
            };

            assert_eq!(
                lt_result, expected,
                "Inconsistency for {} < {}: cmp={:?}, lt={}",
                a_val, b_val, cmp_result,
                lt_result == Base::ONE
            );
        }
    }

    #[test]
    fn test_boundary_values() {
        // Test zero
        let zero = Base::ZERO;
        let one = Base::ONE;

        assert_eq!(compare_field_elements(&zero, &zero), Ordering::Equal);
        assert_eq!(compare_field_elements(&zero, &one), Ordering::Less);
        assert_eq!(field_less_than(&zero, &one), Base::ONE);

        // Test large values
        let large = Base::from(u64::MAX);
        assert_eq!(compare_field_elements(&one, &large), Ordering::Less);
        assert_eq!(field_less_than(&one, &large), Base::ONE);
    }

    #[test]
    fn test_not_boolean_semantics() {
        // not(0) = 1, not(anything else) = 0
        assert_eq!(field_not(&Base::ZERO), Base::ONE);
        assert_eq!(field_not(&Base::ONE), Base::ZERO);
        assert_eq!(field_not(&Base::from(2)), Base::ZERO);
        assert_eq!(field_not(&Base::from(u64::MAX)), Base::ZERO);
    }

    #[test]
    fn test_equal_with_operations() {
        // Test that equal works correctly with field operations
        let a = Base::from(5);
        let b = Base::from(3);
        let c = a + b; // 8

        assert_eq!(field_equal(&c, &Base::from(8)), Base::ONE);
        assert_eq!(field_equal(&c, &Base::from(7)), Base::ZERO);
    }

    #[test]
    fn test_field_less_than_or_equal() {
        let a = Base::from(100);
        let b = Base::from(200);
        assert_eq!(field_less_than_or_equal(&a, &b), Base::ONE);
        assert_eq!(field_less_than_or_equal(&b, &a), Base::ZERO);
        assert_eq!(field_less_than_or_equal(&a, &a), Base::ONE);
    }

    #[test]
    fn test_field_greater_than() {
        let a = Base::from(200);
        let b = Base::from(100);
        assert_eq!(field_greater_than(&a, &b), Base::ONE);
        assert_eq!(field_greater_than(&b, &a), Base::ZERO);
        assert_eq!(field_greater_than(&a, &a), Base::ZERO);
    }

    #[test]
    fn test_field_greater_than_or_equal() {
        let a = Base::from(200);
        let b = Base::from(100);
        assert_eq!(field_greater_than_or_equal(&a, &b), Base::ONE);
        assert_eq!(field_greater_than_or_equal(&b, &a), Base::ZERO);
        assert_eq!(field_greater_than_or_equal(&a, &a), Base::ONE);
    }

    #[test]
    fn test_field_in_range() {
        let value = Base::from(50);
        let min = Base::from(10);
        let max = Base::from(100);

        // Value in range
        assert_eq!(field_in_range(&value, &min, &max), Base::ONE);

        // Value at boundaries
        assert_eq!(field_in_range(&min, &min, &max), Base::ONE);
        assert_eq!(field_in_range(&max, &min, &max), Base::ONE);

        // Value below range
        let below = Base::from(5);
        assert_eq!(field_in_range(&below, &min, &max), Base::ZERO);

        // Value above range
        let above = Base::from(150);
        assert_eq!(field_in_range(&above, &min, &max), Base::ZERO);
    }

    #[test]
    fn test_comparison_helpers_consistency() {
        // Test that helper functions are consistent with compare_field_elements
        let test_pairs = [
            (10u64, 20u64),
            (100, 100),
            (200, 100),
            (0, 1),
        ];

        for &(a_val, b_val) in &test_pairs {
            let a = Base::from(a_val);
            let b = Base::from(b_val);

            let cmp = compare_field_elements(&a, &b);

            // Test <= consistency
            let expected_lte = matches!(cmp, Ordering::Less | Ordering::Equal);
            assert_eq!(
                field_less_than_or_equal(&a, &b) == Base::ONE,
                expected_lte,
                "Inconsistency for {} <= {}: cmp={:?}",
                a_val,
                b_val,
                cmp
            );

            // Test > consistency
            let expected_gt = matches!(cmp, Ordering::Greater);
            assert_eq!(
                field_greater_than(&a, &b) == Base::ONE,
                expected_gt,
                "Inconsistency for {} > {}: cmp={:?}",
                a_val,
                b_val,
                cmp
            );

            // Test >= consistency
            let expected_gte = matches!(cmp, Ordering::Greater | Ordering::Equal);
            assert_eq!(
                field_greater_than_or_equal(&a, &b) == Base::ONE,
                expected_gte,
                "Inconsistency for {} >= {}: cmp={:?}",
                a_val,
                b_val,
                cmp
            );
        }
    }

    #[test]
    fn test_range_edge_cases() {
        // Test with zero
        let zero = Base::ZERO;
        let one = Base::ONE;
        let ten = Base::from(10);

        assert_eq!(field_in_range(&zero, &zero, &ten), Base::ONE);
        assert_eq!(field_in_range(&ten, &zero, &ten), Base::ONE);
        assert_eq!(field_in_range(&one, &zero, &ten), Base::ONE);

        // Test single-value range
        assert_eq!(field_in_range(&one, &one, &one), Base::ONE);
        assert_eq!(field_in_range(&zero, &one, &one), Base::ZERO);
        assert_eq!(field_in_range(&ten, &one, &one), Base::ZERO);

        // Test inverted range (min > max) - should always return ZERO
        assert_eq!(field_in_range(&one, &ten, &zero), Base::ZERO);
    }

    #[test]
    #[ignore] // Run with: cargo test --lib -- --ignored --nocapture
    fn benchmark_compare_operations() {
        use std::time::Instant;

        let iterations = 1_000_000;

        // Benchmark compare_field_elements
        let a = Base::from(123456789);
        let b = Base::from(987654321);
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = compare_field_elements(&a, &b);
        }
        let elapsed = start.elapsed();
        println!(
            "compare_field_elements: {} iterations in {:?} ({:.2} ns/op)",
            iterations,
            elapsed,
            elapsed.as_nanos() as f64 / iterations as f64
        );

        // Benchmark field_less_than
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = field_less_than(&a, &b);
        }
        let elapsed = start.elapsed();
        println!(
            "field_less_than: {} iterations in {:?} ({:.2} ns/op)",
            iterations,
            elapsed,
            elapsed.as_nanos() as f64 / iterations as f64
        );

        // Benchmark field_equal (fast path)
        let c = a;
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = field_equal(&a, &c);
        }
        let elapsed = start.elapsed();
        println!(
            "field_equal (same value): {} iterations in {:?} ({:.2} ns/op)",
            iterations,
            elapsed,
            elapsed.as_nanos() as f64 / iterations as f64
        );

        // Benchmark field_equal (different values)
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = field_equal(&a, &b);
        }
        let elapsed = start.elapsed();
        println!(
            "field_equal (different): {} iterations in {:?} ({:.2} ns/op)",
            iterations,
            elapsed,
            elapsed.as_nanos() as f64 / iterations as f64
        );

        // Benchmark field_not
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = field_not(&a);
        }
        let elapsed = start.elapsed();
        println!(
            "field_not: {} iterations in {:?} ({:.2} ns/op)",
            iterations,
            elapsed,
            elapsed.as_nanos() as f64 / iterations as f64
        );
    }
}
