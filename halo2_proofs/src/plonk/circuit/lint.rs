//! Static analysis linter for detecting unsafe comparison operations.
//!
//! This module provides compile-time (during circuit configuration) detection
//! of potentially unsafe field element comparisons that lack proper range constraints.

use std::collections::{HashMap, HashSet};

use ff::Field;

use super::{Advice, Any, Column, ConstraintSystem, Expression, TableColumn};

/// A warning about a potentially unsafe comparison operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonLintWarning {
    /// The index of the gate containing the unsafe comparison
    pub gate_index: usize,
    /// The name of the gate
    pub gate_name: &'static str,
    /// The index of the constraint within the gate
    pub constraint_index: usize,
    /// The type of comparison operation
    pub operation: ComparisonOp,
    /// The specific warning issue
    pub issue: LintIssue,
}

/// The specific issue detected by the linter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LintIssue {
    /// Columns that lack range checks entirely
    MissingRangeChecks(Vec<Column<Any>>),
    /// Columns with incompatible range sizes being compared
    IncompatibleRangeSizes {
        /// Pairs of (column, detected_range_bits)
        columns_with_sizes: Vec<(Column<Any>, Option<usize>)>,
        /// Explanation of why they're incompatible
        reason: String,
    },
}

/// Types of comparison operations that require range checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparisonOp {
    /// Less-than comparison (Expression::LessThan)
    LessThan,
    /// Equality comparison (Expression::Equal) - less critical but tracked
    Equal,
    /// Logical NOT (Expression::Not)
    Not,
}

impl std::fmt::Display for ComparisonLintWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Potentially unsafe {:?} operation in gate '{}' (index {}, constraint {})",
            self.operation, self.gate_name, self.gate_index, self.constraint_index
        )?;

        match &self.issue {
            LintIssue::MissingRangeChecks(columns) => {
                if !columns.is_empty() {
                    write!(f, "\n  Columns without apparent range checks: ")?;
                    for (i, col) in columns.iter().enumerate() {
                        if i > 0 {
                            write!(f, ", ")?;
                        }
                        write!(f, "{:?}", col)?;
                    }
                }
            }
            LintIssue::IncompatibleRangeSizes { columns_with_sizes, reason } => {
                write!(f, "\n  Incompatible range sizes detected: {}", reason)?;
                write!(f, "\n  Columns involved:")?;
                for (col, size) in columns_with_sizes {
                    write!(f, "\n    {:?} -> ", col)?;
                    if let Some(bits) = size {
                        write!(f, "{} bits", bits)?;
                    } else {
                        write!(f, "unknown size")?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Information about a comparison operation found in an expression.
#[derive(Debug)]
struct ComparisonInfo {
    op: ComparisonOp,
    /// Left-hand side columns (for binary operations)
    left_columns: HashSet<Column<Advice>>,
    /// Right-hand side columns (for binary operations)
    right_columns: HashSet<Column<Advice>>,
}

impl<F: Field> ConstraintSystem<F> {
    /// Analyze the circuit for potentially unsafe comparison operations.
    ///
    /// This performs static analysis on the Expression trees to detect uses of
    /// `less_than()`, `equal()`, and `not()` operations. It then checks whether
    /// the columns involved in these comparisons have associated range constraints
    /// (via lookup tables).
    ///
    /// # Returns
    ///
    /// A vector of warnings for potentially unsafe comparisons. An empty vector
    /// means no issues were detected (though this doesn't guarantee complete safety).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let mut cs = ConstraintSystem::<Fp>::default();
    /// let config = MyCircuit::configure(&mut cs);
    ///
    /// // Check for unsafe comparisons
    /// let warnings = cs.lint_comparisons();
    /// for warning in warnings {
    ///     eprintln!("Warning: {}", warning);
    /// }
    /// ```
    pub fn lint_comparisons(&self) -> Vec<ComparisonLintWarning> {
        let mut warnings = Vec::new();

        // Step 1: Collect range size information for each column
        let column_range_sizes = self.collect_column_range_sizes();

        // Step 2: Analyze each gate for comparison operations
        for (gate_index, gate) in self.gates.iter().enumerate() {
            for (constraint_index, poly) in gate.polynomials().iter().enumerate() {
                // Extract all comparison operations from this constraint
                let comparisons = extract_comparisons(poly);

                for comp in comparisons {
                    // Combine left and right columns for checking
                    let all_columns: HashSet<_> = comp.left_columns.iter()
                        .chain(comp.right_columns.iter())
                        .cloned()
                        .collect();

                    // Check which columns lack range checks
                    let unchecked: Vec<Column<Any>> = all_columns
                        .iter()
                        .filter(|col| !column_range_sizes.contains_key(col))
                        .map(|&col| col.into())
                        .collect();

                    if !unchecked.is_empty() {
                        // Issue 1: Missing range checks
                        warnings.push(ComparisonLintWarning {
                            gate_index,
                            gate_name: gate.name(),
                            constraint_index,
                            operation: comp.op,
                            issue: LintIssue::MissingRangeChecks(unchecked),
                        });
                    } else if matches!(comp.op, ComparisonOp::LessThan | ComparisonOp::Equal) {
                        // Issue 2: Check for incompatible range sizes in binary comparisons
                        if let Some(incompatibility) = check_range_size_compatibility(
                            &comp.left_columns,
                            &comp.right_columns,
                            &column_range_sizes,
                        ) {
                            warnings.push(ComparisonLintWarning {
                                gate_index,
                                gate_name: gate.name(),
                                constraint_index,
                                operation: comp.op,
                                issue: incompatibility,
                            });
                        }
                    }
                }
            }
        }

        warnings
    }

    /// Collect range size information for each column.
    ///
    /// This analyzes lookup tables to determine the bit size of range checks.
    /// Returns a map from Column<Advice> to the estimated bit size (or 0 for unknown).
    ///
    /// Heuristic: We estimate table size by looking at the table column paired
    /// with each advice column in lookup constraints. A size of 0 means
    /// "range-checked but size unknown".
    fn collect_column_range_sizes(&self) -> HashMap<Column<Advice>, usize> {
        let mut column_sizes: HashMap<Column<Advice>, Vec<usize>> = HashMap::new();

        for lookup in &self.lookups {
            // For each lookup, pair input expressions with table expressions
            for (input_expr, table_expr) in lookup.input_expressions.iter()
                .zip(lookup.table_expressions.iter())
            {
                // Extract columns from the input expression
                let mut input_columns = HashSet::new();
                collect_advice_columns(input_expr, &mut input_columns);

                // Try to estimate the table size from the table expression
                let table_size_bits = estimate_table_size(table_expr, &self.table_metadata).unwrap_or(0);

                // Associate this size with all columns in the input
                // Size of 0 means "range-checked but size unknown"
                for col in input_columns {
                    column_sizes.entry(col)
                        .or_insert_with(Vec::new)
                        .push(table_size_bits);
                }
            }
        }

        // Take the minimum size for each column (most restrictive)
        // or if multiple sizes exist, use the most common one
        column_sizes.into_iter()
            .map(|(col, sizes)| {
                // Filter out zeros (unknown sizes)
                let known_sizes: Vec<_> = sizes.iter().filter(|&&s| s > 0).copied().collect();
                let size = if known_sizes.is_empty() {
                    0  // All sizes unknown
                } else {
                    *known_sizes.iter().min().unwrap()
                };
                (col, size)
            })
            .collect()
    }
}

/// Estimate the size (in bits) of a lookup table from its expression.
///
/// This function looks up the table size from the metadata HashMap that
/// was populated when the lookup table columns were annotated with their
/// sizes via `ConstraintSystem::annotate_lookup_table_size()`.
///
/// # Arguments
///
/// * `table_expr` - The table expression from a lookup argument
/// * `table_metadata` - HashMap mapping TableColumn to their bit sizes
///
/// # Returns
///
/// * `Some(bits)` - If the table column was found in metadata
/// * `None` - If the table wasn't annotated or expression doesn't contain a simple fixed column
///
/// # Example
///
/// ```ignore
/// // In configure:
/// let table_8bit = meta.lookup_table_column();
/// meta.annotate_lookup_table_size(table_8bit, 8);
///
/// // Later, during linting:
/// let size = estimate_table_size(&table_expr, &metadata); // Returns Some(8)
/// ```
fn estimate_table_size<F: Field>(
    table_expr: &Expression<F>,
    table_metadata: &std::collections::HashMap<TableColumn, usize>,
) -> Option<usize> {
    // Try to extract a Fixed column query from the expression
    // Table expressions are typically just simple Fixed column queries
    let fixed_column_index = extract_fixed_column(table_expr)?;

    // Search through metadata to find a TableColumn with matching inner column index
    for (table_col, &bit_size) in table_metadata.iter() {
        if table_col.inner().index() == fixed_column_index {
            return Some(bit_size);
        }
    }

    None
}

/// Extract the column index from a Fixed column expression.
///
/// Returns Some(column_index) if the expression is a simple Fixed column query,
/// otherwise None.
fn extract_fixed_column<F: Field>(expr: &Expression<F>) -> Option<usize> {
    match expr {
        Expression::Fixed(query) => Some(query.column_index),
        _ => None,
    }
}

/// Check if the range sizes of compared columns are compatible.
///
/// Returns Some(LintIssue) if incompatible, None if compatible or unknown.
fn check_range_size_compatibility(
    left_columns: &HashSet<Column<Advice>>,
    right_columns: &HashSet<Column<Advice>>,
    column_sizes: &HashMap<Column<Advice>, usize>,
) -> Option<LintIssue> {
    // Get sizes for left columns
    let left_sizes: Vec<_> = left_columns.iter()
        .map(|col| (*col, column_sizes.get(col).copied().unwrap_or(0)))
        .collect();

    // Get sizes for right columns
    let right_sizes: Vec<_> = right_columns.iter()
        .map(|col| (*col, column_sizes.get(col).copied().unwrap_or(0)))
        .collect();

    // Determine the actual sizes (ignoring 0=unknown)
    let left_known_sizes: Vec<usize> = left_sizes.iter()
        .filter_map(|(_, size)| if *size > 0 { Some(*size) } else { None })
        .collect();
    let right_known_sizes: Vec<usize> = right_sizes.iter()
        .filter_map(|(_, size)| if *size > 0 { Some(*size) } else { None })
        .collect();

    // If we don't know any sizes, we can't check compatibility
    if left_known_sizes.is_empty() || right_known_sizes.is_empty() {
        return None;
    }

    // Get max size from each side
    let left_max = left_known_sizes.iter().max().copied().unwrap();
    let right_max = right_known_sizes.iter().max().copied().unwrap();

    // Check for incompatibility: sizes differ by more than 1 bit
    // (1 bit difference might be intentional, but more is suspicious)
    if left_max != right_max && (left_max.abs_diff(right_max) > 1) {
        let mut columns_with_sizes: Vec<(Column<Any>, Option<usize>)> = Vec::new();

        for (col, size) in left_sizes {
            let display_size = if size > 0 { Some(size) } else { None };
            columns_with_sizes.push((col.into(), display_size));
        }
        for (col, size) in right_sizes {
            let display_size = if size > 0 { Some(size) } else { None };
            columns_with_sizes.push((col.into(), display_size));
        }

        Some(LintIssue::IncompatibleRangeSizes {
            columns_with_sizes,
            reason: format!(
                "Left side has {} bit range, right side has {} bit range (difference: {} bits)",
                left_max,
                right_max,
                left_max.abs_diff(right_max)
            ),
        })
    } else {
        None
    }
}

/// Extract all comparison operations from an expression tree.
fn extract_comparisons<F: Field>(expr: &Expression<F>) -> Vec<ComparisonInfo> {
    let mut comparisons = Vec::new();
    extract_comparisons_recursive(expr, &mut comparisons);
    comparisons
}

/// Recursively extract comparison operations using pattern matching.
fn extract_comparisons_recursive<F: Field>(
    expr: &Expression<F>,
    comparisons: &mut Vec<ComparisonInfo>,
) {
    match expr {
        Expression::LessThan(a, b) => {
            // Found a LessThan operation!
            let mut left_columns = HashSet::new();
            let mut right_columns = HashSet::new();
            collect_advice_columns(a, &mut left_columns);
            collect_advice_columns(b, &mut right_columns);

            comparisons.push(ComparisonInfo {
                op: ComparisonOp::LessThan,
                left_columns,
                right_columns,
            });

            // Continue searching in sub-expressions
            extract_comparisons_recursive(a, comparisons);
            extract_comparisons_recursive(b, comparisons);
        }
        Expression::Equal(a, b) => {
            // Found an Equal operation
            let mut left_columns = HashSet::new();
            let mut right_columns = HashSet::new();
            collect_advice_columns(a, &mut left_columns);
            collect_advice_columns(b, &mut right_columns);

            comparisons.push(ComparisonInfo {
                op: ComparisonOp::Equal,
                left_columns,
                right_columns,
            });

            // Continue searching in sub-expressions
            extract_comparisons_recursive(a, comparisons);
            extract_comparisons_recursive(b, comparisons);
        }
        Expression::Not(a) => {
            // Found a Not operation (unary, so left=operand, right=empty)
            let mut left_columns = HashSet::new();
            collect_advice_columns(a, &mut left_columns);

            comparisons.push(ComparisonInfo {
                op: ComparisonOp::Not,
                left_columns,
                right_columns: HashSet::new(),
            });

            // Continue searching in sub-expression
            extract_comparisons_recursive(a, comparisons);
        }
        // Recursively search other expression types
        Expression::Negated(a) => extract_comparisons_recursive(a, comparisons),
        Expression::Sum(a, b) | Expression::Product(a, b) => {
            extract_comparisons_recursive(a, comparisons);
            extract_comparisons_recursive(b, comparisons);
        }
        Expression::Scaled(a, _) => extract_comparisons_recursive(a, comparisons),
        // Leaf nodes: no recursion needed
        Expression::Constant(_)
        | Expression::Selector(_)
        | Expression::Fixed(_)
        | Expression::Advice(_)
        | Expression::Instance(_) => {}
    }
}

/// Recursively collect all advice columns referenced in an expression.
fn collect_advice_columns<F: Field>(
    expr: &Expression<F>,
    columns: &mut HashSet<Column<Advice>>,
) {
    match expr {
        Expression::Advice(query) => {
            // Found an advice column reference
            columns.insert(Column {
                index: query.column_index,
                column_type: Advice,
            });
        }
        // Recursively search in compound expressions
        Expression::Negated(a) | Expression::Scaled(a, _) | Expression::Not(a) => {
            collect_advice_columns(a, columns);
        }
        Expression::Sum(a, b)
        | Expression::Product(a, b)
        | Expression::LessThan(a, b)
        | Expression::Equal(a, b) => {
            collect_advice_columns(a, columns);
            collect_advice_columns(b, columns);
        }
        // Leaf nodes or non-advice columns: no action needed
        Expression::Constant(_)
        | Expression::Selector(_)
        | Expression::Fixed(_)
        | Expression::Instance(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pasta::Fp,
        plonk::ConstraintSystem,
        poly::Rotation,
    };

    #[test]
    fn test_lint_detects_unsafe_comparison() {
        let mut cs = ConstraintSystem::<Fp>::default();
        let a = cs.advice_column();
        let b = cs.advice_column();
        let s = cs.selector();

        // Create a gate with unsafe less_than comparison (no range checks)
        cs.create_gate("unsafe_comparison", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let s = meta.query_selector(s);

            // This should trigger a warning!
            vec![s * a.less_than(b)]
        });

        let warnings = cs.lint_comparisons();

        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].operation, ComparisonOp::LessThan);
        assert_eq!(warnings[0].gate_name, "unsafe_comparison");
    }

    #[test]
    fn test_lint_allows_range_checked_comparison() {
        let mut cs = ConstraintSystem::<Fp>::default();
        let a = cs.advice_column();
        let b = cs.advice_column();
        let s = cs.selector();
        let table = cs.lookup_table_column();

        // Add range checks via lookup
        cs.lookup(|meta| {
            let a = meta.query_advice(a, Rotation::cur());
            vec![(a, table)]
        });

        cs.lookup(|meta| {
            let b = meta.query_advice(b, Rotation::cur());
            vec![(b, table)]
        });

        // Now create comparison - should be safe
        cs.create_gate("safe_comparison", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let s = meta.query_selector(s);

            vec![s * a.less_than(b)]
        });

        let warnings = cs.lint_comparisons();

        // Should have no warnings since both columns are range-checked
        assert_eq!(warnings.len(), 0);
    }

    #[test]
    fn test_lint_detects_equal_and_not() {
        let mut cs = ConstraintSystem::<Fp>::default();
        let a = cs.advice_column();
        let b = cs.advice_column();

        cs.create_gate("test_ops", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());

            vec![
                a.clone().equal(b),  // Should warn
                a.not(),              // Should warn
            ]
        });

        let warnings = cs.lint_comparisons();

        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w.operation == ComparisonOp::Equal));
        assert!(warnings.iter().any(|w| w.operation == ComparisonOp::Not));
    }

    #[test]
    fn test_lint_detects_incompatible_range_sizes() {
        let mut cs = ConstraintSystem::<Fp>::default();
        let a = cs.advice_column();
        let b = cs.advice_column();
        let s = cs.selector();

        // Create two lookup tables with different sizes
        let table_8bit = cs.lookup_table_column();
        let table_32bit = cs.lookup_table_column();

        // Annotate their sizes
        cs.annotate_lookup_table_size(table_8bit, 8);
        cs.annotate_lookup_table_size(table_32bit, 32);

        // Range-check column 'a' with 8-bit table
        cs.lookup(|meta| {
            let a = meta.query_advice(a, Rotation::cur());
            vec![(a, table_8bit)]
        });

        // Range-check column 'b' with 32-bit table
        cs.lookup(|meta| {
            let b = meta.query_advice(b, Rotation::cur());
            vec![(b, table_32bit)]
        });

        // Create a comparison between columns with incompatible ranges
        cs.create_gate("incompatible_comparison", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let s = meta.query_selector(s);

            vec![s * a.less_than(b)]
        });

        let warnings = cs.lint_comparisons();

        // Should detect the incompatible range size issue
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].operation, ComparisonOp::LessThan);
        assert_eq!(warnings[0].gate_name, "incompatible_comparison");

        match &warnings[0].issue {
            LintIssue::IncompatibleRangeSizes { columns_with_sizes, reason } => {
                assert_eq!(columns_with_sizes.len(), 2);
                assert!(reason.contains("8 bit"));
                assert!(reason.contains("32 bit"));
            }
            _ => panic!("Expected IncompatibleRangeSizes issue"),
        }
    }

    #[test]
    fn test_lint_allows_compatible_range_sizes() {
        let mut cs = ConstraintSystem::<Fp>::default();
        let a = cs.advice_column();
        let b = cs.advice_column();
        let s = cs.selector();

        // Create two lookup tables with the same size
        let table_8bit_a = cs.lookup_table_column();
        let table_8bit_b = cs.lookup_table_column();

        // Annotate their sizes (both 8-bit)
        cs.annotate_lookup_table_size(table_8bit_a, 8);
        cs.annotate_lookup_table_size(table_8bit_b, 8);

        // Range-check both columns with 8-bit tables
        cs.lookup(|meta| {
            let a = meta.query_advice(a, Rotation::cur());
            vec![(a, table_8bit_a)]
        });

        cs.lookup(|meta| {
            let b = meta.query_advice(b, Rotation::cur());
            vec![(b, table_8bit_b)]
        });

        // Create a comparison between columns with compatible ranges
        cs.create_gate("compatible_comparison", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());
            let s = meta.query_selector(s);

            vec![s * a.less_than(b)]
        });

        let warnings = cs.lint_comparisons();

        // Should NOT detect any issues since ranges are compatible
        assert_eq!(warnings.len(), 0);
    }

    #[test]
    fn test_lint_detects_extreme_size_mismatch() {
        let mut cs = ConstraintSystem::<Fp>::default();
        let a = cs.advice_column();
        let b = cs.advice_column();

        // Create tables with very different sizes
        let table_8bit = cs.lookup_table_column();
        let table_64bit = cs.lookup_table_column();

        cs.annotate_lookup_table_size(table_8bit, 8);
        cs.annotate_lookup_table_size(table_64bit, 64);

        cs.lookup(|meta| {
            let a = meta.query_advice(a, Rotation::cur());
            vec![(a, table_8bit)]
        });

        cs.lookup(|meta| {
            let b = meta.query_advice(b, Rotation::cur());
            vec![(b, table_64bit)]
        });

        cs.create_gate("extreme_mismatch", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());

            vec![a.less_than(b)]
        });

        let warnings = cs.lint_comparisons();

        assert_eq!(warnings.len(), 1);
        match &warnings[0].issue {
            LintIssue::IncompatibleRangeSizes { reason, .. } => {
                assert!(reason.contains("56 bits")); // 64 - 8 = 56 bit difference
            }
            _ => panic!("Expected IncompatibleRangeSizes issue"),
        }
    }

    #[test]
    fn test_lint_with_range_check_gadgets() {
        use crate::plonk::gadgets::range_check_lookup::RangeCheckLookupConfig;

        let mut cs = ConstraintSystem::<Fp>::default();
        let a = cs.advice_column();
        let b = cs.advice_column();

        // Use the range check gadgets which automatically annotate sizes
        let _range_8bit = RangeCheckLookupConfig::configure(&mut cs, a, 8);
        let _range_16bit = RangeCheckLookupConfig::configure(&mut cs, b, 16);

        // Create a comparison between columns with incompatible ranges
        cs.create_gate("gadget_comparison", |meta| {
            let a = meta.query_advice(a, Rotation::cur());
            let b = meta.query_advice(b, Rotation::cur());

            vec![a.less_than(b)]
        });

        let warnings = cs.lint_comparisons();

        // Should detect the incompatible range size issue (8 vs 16 = 8 bit difference)
        assert_eq!(warnings.len(), 1);
        match &warnings[0].issue {
            LintIssue::IncompatibleRangeSizes { columns_with_sizes, reason } => {
                assert_eq!(columns_with_sizes.len(), 2);
                assert!(reason.contains("8 bit"));
                assert!(reason.contains("16 bit"));
            }
            _ => panic!("Expected IncompatibleRangeSizes issue, got {:?}", warnings[0].issue),
        }
    }
}
