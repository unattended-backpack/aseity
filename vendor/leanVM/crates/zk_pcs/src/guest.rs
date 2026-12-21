//! The in-guest verifier of a leanPCS opening (`guests/lean_pcs.py`): its source, its placeholders, and the hint
//! streams it reads for one opening.
//!
//! The source is spliced after the helpers of `guests/lean_ethereum.py`: their constants, then this source's, then
//! their functions, then this source's, then the caller's `main`. Its placeholders are filled from
//! [`placeholders`], the helpers' from the aggregation guest's map.

use std::collections::BTreeMap;

use lean_pcs_verifier::{
    EXT_DEG, Level, MAX_VARIABLES, MIN_VARIABLES, PcsClaim, VERSION, claim_iv, ladder, to_coefficient_order,
};
use verifier::{
    Digest, E, K, MAX_LOG_INV_RATE, MIN_LOG_INV_RATE, QUERY_GRINDING_BITS, Subspace, Transcript, VerifierError, dot,
    eq_kernel, ext_row, novel_eval, sample_queries, subspace_roots, sumcheck,
};

/// The in-guest verifier's zkDSL.
pub const SOURCE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/lean_pcs.py"));

/// The hint stream of the proof's scalars, in the order the verifier reads them: one entry.
pub const STREAM: &str = "pcs_stream";
/// The hint stream of the opened rows: one entry a query, level by level, each level's queries in the order they are
/// sampled. A row of level 0 is its `2^fold` words, one a cell; a later row is its `3 2^fold` words two a cell.
pub const LEAVES: &str = "pcs_leaf";
/// The hint stream of the Merkle siblings: one entry a query, in the order of [`LEAVES`], two cells a sibling, the
/// bottom one first.
pub const SIBLINGS: &str = "pcs_siblings";

/// A hint stream: its name and its entries.
pub type HintStream = (String, Vec<Vec<E>>);

/// The integer whose little-endian bytes are `"leanPCS-ood" || VERSION`, the start of each out-of-domain
/// coordinate's hash input before `n`.
fn ood_head() -> u128 {
    let bytes = [&b"leanPCS-ood"[..], &[VERSION]].concat();
    bytes.iter().rev().fold(0, |acc, &byte| acc << 8 | u128::from(byte))
}

/// The shapes the guest's tables hold, `(n, log_inv_rate)`, rate-major: shape `(r - 1) (MAX - MIN + 1) + n - MIN`.
fn shapes() -> impl Iterator<Item = (usize, usize)> {
    (MIN_LOG_INV_RATE..=MAX_LOG_INV_RATE).flat_map(|rate| (MIN_VARIABLES..=MAX_VARIABLES).map(move |n| (n, rate)))
}

/// `ceil(log2(x))` for `x >= 1`.
fn log2_ceil(x: usize) -> usize {
    x.next_power_of_two().ilog2() as usize
}

/// A table of the guest: a constant array of integers.
fn array(values: &[usize]) -> String {
    format!(
        "[{}]",
        values.iter().map(usize::to_string).collect::<Vec<_>>().join(", ")
    )
}

/// The corrections of `induced_aux_weight` at the code switch from `level` to `next`: each carried cell `k` whose
/// factor is not its row's middle cell's, with the code of the sum of the two factors (`1`, `What_(d_i)` and
/// `1 + What_(d_i)` as 0, 1 and 2), and the row's `one_end` and `top_end`. As `lean_pcs_verifier`'s whir.rs.
fn aux_corrections(level: &Level, next: &Level) -> (usize, usize, Vec<(usize, usize)>) {
    let lanes = 1 << next.fold;
    let next_aux_len = (level.seed_mask_aux_len() + level.pad_len) / lanes;
    let kind = |k: usize| usize::from(k >= level.seed_mask_len()) + usize::from(k >= level.seed_mask_aux_len());
    let middle_kind = |h: usize| kind(h * lanes + lanes / 2);
    let one_end = (0..next_aux_len).take_while(|&h| middle_kind(h) == 0).count();
    let top_end = (0..next_aux_len).take_while(|&h| middle_kind(h) <= 1).count();
    // The factors 1, top and 0 as the K-linear forms (constant, top coefficient): their sum's code.
    let form = |kind: usize| [(1, 0), (0, 1), (0, 0)][kind];
    let corrections = (0..next_aux_len * lanes)
        .filter(|&k| kind(k) != middle_kind(k / lanes))
        .map(|k| {
            let ((a, b), (c, d)) = (form(kind(k)), form(middle_kind(k / lanes)));
            let code = match (a ^ c, b ^ d) {
                (1, 0) => 0,
                (0, 1) => 1,
                (1, 1) => 2,
                _ => unreachable!("two different factors"),
            };
            (k, code)
        })
        .collect();
    (one_end, top_end, corrections)
}

/// The values of the verifier's placeholders, by name: its constants, and the levels of every shape from
/// `lean_pcs_verifier::ladder`, flattened into per-level tables that a shape's first level and level count index.
pub fn placeholders() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut set = |name: &str, value: String| {
        assert!(
            map.insert(format!("{name}_PLACEHOLDER"), value).is_none(),
            "{name} set twice"
        );
    };
    set("PCS_VERSION", VERSION.to_string());
    set("PCS_OOD_HEAD", ood_head().to_string());
    set("PCS_MAX_N", MAX_VARIABLES.to_string());
    set("PCS_MIN_N", MIN_VARIABLES.to_string());
    set("PCS_N_COUNT", (MAX_VARIABLES - MIN_VARIABLES + 1).to_string());
    set("PCS_MIN_RATE", MIN_LOG_INV_RATE.to_string());
    set("PCS_EXT_DEG", EXT_DEG.to_string());

    let mut tables: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut push = |name: &'static str, value: usize| tables.entry(name).or_default().push(value);
    let (mut first, mut corrections) = (0, 0);
    let mut caps = BTreeMap::<&str, usize>::new();
    let mut cap = |name: &'static str, value: usize| {
        let entry = caps.entry(name).or_insert(0);
        *entry = (*entry).max(value);
    };
    for (n, rate) in shapes() {
        let levels = ladder(n, rate).expect("a supported shape");
        push("PCS_SHAPE_FIRST", first);
        push("PCS_SHAPE_LEVELS", levels.len());
        first += levels.len();
        let mut stream = 0;
        let mut folds = 0;
        for (index, level) in levels.iter().enumerate() {
            folds += level.fold;
            push("PCS_FOLD", level.fold);
            push("PCS_QUERIES", level.queries);
            push("PCS_MAIN_VARS", level.main_vars);
            push("PCS_MASK_LEN", level.mask_len);
            push("PCS_PAD_LEN", level.pad_len);
            push("PCS_SEED_LEN", level.seed_len());
            push("PCS_SEED_MASK_LEN", level.seed_mask_len());
            push("PCS_SMA_LEN", level.seed_mask_aux_len());
            push("PCS_LANE_LEN", level.lane_len());
            push("PCS_LOG_LANE", level.log_lane_len());
            push("PCS_LOG_DOMAIN", level.log_domain());
            push("PCS_LOW_BITS", log2_ceil(level.seed_mask_aux_len()));
            push("PCS_FOLD_END", folds);
            let per_word = 192 / level.log_domain();
            push("PCS_PER_WORD", per_word);
            push("PCS_SAMPLES", level.queries.div_ceil(per_word));
            cap("PCS_DEPTH_CAP", level.log_domain());
            cap("PCS_LOG_LANE_CAP", level.log_lane_len());
            cap("PCS_SMA_CAP", level.seed_mask_aux_len() + level.pad_len);
            cap("PCS_SAMPLE_BITS_CAP", per_word * level.log_domain());
            if index == 0 {
                cap("PCS_LEAF0_CAP", 1 << level.fold);
            } else {
                // A later row's cells, two words a cell, and the base case's two more for the element it appends.
                cap("PCS_ROW_CELLS_CAP", (EXT_DEG << level.fold) / 2 + 2);
            }
            stream += 1 + 2 * level.fold;
            match levels.get(index + 1) {
                Some(next) => {
                    let (one_end, top_end, list) = aux_corrections(level, next);
                    push("PCS_NEXT_AUX", (level.seed_mask_aux_len() + level.pad_len) >> next.fold);
                    push("PCS_ONE_END", one_end);
                    push("PCS_TOP_END", top_end);
                    push("PCS_CORR_FIRST", corrections);
                    push("PCS_CORR_COUNT", list.len());
                    corrections += list.len();
                    cap("PCS_AUX_CAP", (level.seed_mask_aux_len() + level.pad_len) >> next.fold);
                    cap("PCS_CORR_CAP", list.len());
                    for (k, code) in list {
                        push("PCS_CORR_K", k);
                        push("PCS_CORR_CODE", code);
                    }
                    stream += 2 + 1 + 1;
                }
                None => {
                    for name in [
                        "PCS_NEXT_AUX",
                        "PCS_ONE_END",
                        "PCS_TOP_END",
                        "PCS_CORR_FIRST",
                        "PCS_CORR_COUNT",
                    ] {
                        push(name, 0);
                    }
                    cap("PCS_LANE_CAP", level.lane_len());
                    cap("PCS_BASE_LOG_LANE_CAP", level.log_lane_len());
                    cap("PCS_BASE_MAIN_CAP", 1 << level.main_vars);
                    stream += 1 + level.lane_len() + 1 + 2 * level.main_vars;
                }
            }
        }
        push("PCS_STREAM_LEN", stream);
    }
    for (name, values) in &tables {
        set(name, array(values));
    }
    // `What_i = W_i / W_i(beta_i)` for `i < log_lane_len`: the normalizers' roots and their inverses, which every
    // level's subspace shares (`Subspace::new(log_lane_len - 1)`).
    let roots = subspace_roots(caps["PCS_LOG_LANE_CAP"]);
    let aux_bits = log2_ceil(caps["PCS_AUX_CAP"]);
    caps.insert("PCS_AUX_BITS", aux_bits);
    for (name, value) in caps {
        set(name, value.to_string());
    }
    let literal = |values: Vec<K>| {
        format!(
            "[{}]",
            values.iter().map(|k| k.0.to_string()).collect::<Vec<_>>().join(", ")
        )
    };
    set("PCS_SUBSPACE_ROOT", literal(roots.clone()));
    set(
        "PCS_SUBSPACE_INV",
        literal(roots.iter().map(|root| root.inv()).collect()),
    );
    map
}

/// The hint streams the guest reads for the opening of `claim` at the rate exponent `log_inv_rate` in `proof`:
/// [`STREAM`], [`LEAVES`] and [`SIBLINGS`]. They are read off the proof as the Rust verifier reads it, the checks
/// left out, so a proof that the Rust verifier rejects for a failed check still gives them. A proof whose bytes do
/// not frame the opening (too short, or too long) gives none: the guest has no counterpart of that check, so a caller
/// must make it here.
pub fn hints(claim: &PcsClaim, log_inv_rate: usize, proof: &[u8]) -> Result<Vec<HintStream>, VerifierError> {
    let levels = ladder(claim.n(), log_inv_rate).ok_or(VerifierError::WhirShape)?;
    let mut transcript = Transcript::new(proof, claim_iv(claim), Digest([0; 32]), false);
    let anywhere = Digest([0; 32]);
    transcript.next_scalar()?;
    transcript.sample();
    for (index, level) in levels.iter().enumerate() {
        let (alphas, _) = sumcheck(&mut transcript, E::ZERO, 3, &vec![None; level.fold])?;
        if index + 1 < levels.len() {
            transcript.next_digest()?;
            transcript.samples(level.log_lane_len() + level.pad_len);
            transcript.next_scalar()?;
            transcript.grind_check(QUERY_GRINDING_BITS)?;
            let queries = sample_queries(&mut transcript, level.log_domain(), level.queries);
            transcript.sample();
            let leaf_words = if index == 0 { 1 } else { EXT_DEG } << level.fold;
            transcript.merkle(anywhere, level.log_domain(), &queries, leaf_words, leaf_words)?;
            transcript.next_scalar()?;
            transcript.sample();
        } else {
            transcript.next_scalar()?;
            let gamma_star = transcript.sample();
            let answer = transcript.next_scalars(level.lane_len())?;
            transcript.grind_check(QUERY_GRINDING_BITS)?;
            let queries = sample_queries(&mut transcript, level.log_domain(), level.queries);
            sumcheck(&mut transcript, E::ZERO, 3, &vec![None; level.main_vars])?;
            // The leaf's last element, which the proof leaves out, as the Rust verifier completes it: the siblings
            // that one opened path gives another are hashed from it.
            let (coefficients, eqs) = (to_coefficient_order(level, &answer), eq_kernel(&alphas));
            let subspace = Subspace::new(level.log_lane_len() - 1);
            let row_words = EXT_DEG << level.fold;
            transcript.merkle_with(
                anywhere,
                level.log_domain(),
                &queries,
                row_words,
                row_words,
                |x, row| {
                    let g = novel_eval(&coefficients, &subspace.at(K(x))) + gamma_star * dot(&eqs, &ext_row(row));
                    row.extend([g.c0, g.c1, g.c2].map(K));
                },
            )?;
        }
    }
    let read = transcript.finish()?;
    let (mut leaves, mut siblings) = (Vec::new(), Vec::new());
    for (index, (paths, level)) in read.openings.iter().zip(&levels).enumerate() {
        for path in paths {
            let row = &path.leaf[..if index == 0 { 1 } else { EXT_DEG } << level.fold];
            leaves.push(if index == 0 {
                row.iter().map(|word| E::new(word.0, 0, 0)).collect()
            } else {
                row.chunks(2).map(|pair| E::new(pair[0].0, pair[1].0, 0)).collect()
            });
            siblings.push(
                (path.siblings.iter())
                    .flat_map(|sibling| {
                        let (low, high) = Digest(*sibling).halves();
                        [low, high]
                    })
                    .collect(),
            );
        }
    }
    Ok(vec![
        (STREAM.into(), vec![read.scalars]),
        (LEAVES.into(), leaves),
        (SIBLINGS.into(), siblings),
    ])
}
