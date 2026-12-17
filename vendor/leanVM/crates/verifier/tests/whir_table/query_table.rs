//! Pins `crates/verifier`'s `WHIR_QUERIES` against the search. The pins of the Lean verifier's copies, which read
//! `formal/`, are not carried: pcs vendors leanVM without `formal/`.

use crate::search::{self, WhirLevelConfig};
use crate::shapes;
use verifier::{MAX_LOG_INV_RATE, MAX_STACKED_LOG, MIN_LOG_INV_RATE, MIN_STACKED_LOG};


/// A table's entries, per rate, per stack size in the window, each a list `[q,…]`.
fn entries(queries: impl Fn(usize, usize) -> Vec<usize>) -> Vec<Vec<String>> {
    (MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE)
        .map(|rate| {
            (MIN_STACKED_LOG..=MAX_STACKED_LOG)
                .map(|log_n| {
                    let counts: Vec<String> = queries(rate, log_n).iter().map(usize::to_string).collect();
                    format!("[{}]", counts.join(","))
                })
                .collect()
        })
        .collect()
}

/// The table as the Lean literal, without whitespace: `[[[q,…],…],…]`.
fn lean_literal(rows: &[Vec<String>]) -> String {
    let rows: Vec<String> = rows.iter().map(|row| format!("[{}]", row.join(","))).collect();
    format!("[{}]", rows.join(","))
}

#[test]
fn whir_query_table_matches_the_search() {
    for (rate, log_n) in shapes() {
        let levels = search::levels(log_n, rate);
        let column = |f: fn(&WhirLevelConfig) -> usize| levels.iter().map(f).collect::<Vec<_>>();
        assert_eq!(
            verifier::whir_queries(log_n, rate),
            Some(&column(|lv| lv.queries)[..]),
            "rate {rate}, log_n {log_n}: crates/verifier's WHIR_QUERIES is stale, regenerate it with print_whir_query_table"
        );
        let table = verifier::derive_config(log_n, rate).unwrap();
        assert_eq!(
            (table.folds, table.log_inv_rates),
            (column(|lv| lv.k), column(|lv| lv.log_inv_rate)),
            "rate {rate}, log_n {log_n}: crates/verifier's ladder differs from the search's"
        );
    }
}

/// Regenerates the literals: the rows go over `WHIR_QUERIES` in `crates/verifier/src/whir.rs`,
/// the last line over `queryTable` in `formal/Statement/LeanVmVerifier.lean`.
/// `cargo test --release -p verifier --test whir_table print_whir_query_table -- --ignored --nocapture`
#[test]
#[ignore = "manual table regeneration"]
fn print_whir_query_table() {
    let rows = entries(|rate, log_n| search::levels(log_n, rate).iter().map(|lv| lv.queries).collect());
    for row in &rows {
        let row: Vec<String> = row.iter().map(|entry| format!("&{entry}")).collect();
        println!("    [{}],", row.join(", "));
    }
    println!("{}", lean_literal(&rows));
}
