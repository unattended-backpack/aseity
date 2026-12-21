//! The in-guest verifier's hooks for a batch node's byte binding (`guests/binding.py`), applied to upstream's
//! verifier only as the join is assembled: upstream's guest file stays as vendored, so upstream's own aggregation
//! guest, and its pinned `PROTOCOL_VERSION`, are unchanged. Each edit replaces text that must stand exactly once.
//!
//! What they do: `verify_sub` takes a record `bind` (0 at every call but the batch node's) and leaves there where its
//! front ends and the front's values; `open_stacked` takes it, returns its end cursor and records how many openings
//! it made and where each later level's root was read in the stream (a root is 32 bytes of the front, a scalar 24);
//! `level_queries` records each opening's links, shape and cap; `opening_queries` returns its links; a path's run
//! (`walk_run`) keeps one more cell, the tie `walk_path` was hinted.

/// The edits, each `(old, new)`, in order.
pub(super) const EDITS: &[(&str, &str)] = &[
    (
        r#"def walk_run(path_depth: Const):
    # A path's run, of path_depth // QW windows: level l's node at cells 4l, 4l + 1 and its sibling
    # at 4l + 2, 4l + 3, from the leaf up, then the cap leaf's node, then the position's windows
    # (`decode_query_windows`), its path's and the cap leaf's index.
    if const(path_depth == QW):
        walk = StackBuf(4 * QW + 4)
    elif const(path_depth == 2 * QW):
        walk = StackBuf(8 * QW + 5)
    elif const(path_depth == 3 * QW):
        walk = StackBuf(12 * QW + 6)
    else:
        walk = StackBuf(16 * QW + 7)
    return walk

"#,
        r#"def walk_run(path_depth: Const):
    # A path's run, of path_depth // QW windows: level l's node at cells 4l, 4l + 1 and its sibling
    # at 4l + 2, 4l + 3, from the leaf up, then the cap leaf's node, then the position's windows
    # (`decode_query_windows`), its path's and the cap leaf's index. Last, the hinted g^tie the path
    # was tied by (`walk_path`): what a batch node's byte binding reads back (pcs deviation, `bind_*`
    # in `crates/hub/guests/binding.py`).
    if const(path_depth == QW):
        walk = StackBuf(4 * QW + 5)
    elif const(path_depth == 2 * QW):
        walk = StackBuf(8 * QW + 6)
    elif const(path_depth == 3 * QW):
        walk = StackBuf(12 * QW + 7)
    else:
        walk = StackBuf(16 * QW + 8)
    return walk

"#,
    ),
    (
        r#"    win = 4 * path_depth + 2
    for i in unroll(0, path_depth // QW + 1):
        walk[win + i] = wins[GEN ** i]
    for lvl in unroll(0, path_depth):
        hint_witness(walk[4 * lvl + 2:4 * lvl + 4], "merkle_children")
    if const(path_depth == QW):"#,
        r#"    win = 4 * path_depth + 2
    for i in unroll(0, path_depth // QW + 1):
        walk[win + i] = wins[GEN ** i]
    walk[win + path_depth // QW + 1] = tie
    for lvl in unroll(0, path_depth):
        hint_witness(walk[4 * lvl + 2:4 * lvl + 4], "merkle_children")
    if const(path_depth == QW):"#,
    ),
    (
        r#"            link = loop_links * xi
            opening_query(cap, flags, eqw, queries, link, tabs, n_last, 0, base, folds, leaf_cells, path_depth)
    return


def level_repeats(queries, repeats_g, n_last):"#,
        r#"            link = loop_links * xi
            opening_query(cap, flags, eqw, queries, link, tabs, n_last, 0, base, folds, leaf_cells, path_depth)
    return links


def level_repeats(queries, repeats_g, n_last):"#,
    ),
    (
        r#"def level_queries(lam, alphas, hs, queries, zeros, tabs, n_queries: Const,"#,
        r#"def level_queries(lam, alphas, hs, queries, zeros, tabs, rec, n_queries: Const,"#,
    ),
    (
        r#"    opening_queries(cap * GEN ** (2 ** (cap_depth + 1)), flags * GEN ** (2 ** cap_depth), eqw, queries, tabs, counts[0], odd_g, GEN ** (n_queries - 1), zeros, base, folds, leaf_cells, depth - cap_depth)
    level_repeats(queries, GEN ** n_queries / distinct_g, GEN ** (n_queries - 1))"#,
        r#"    links = opening_queries(cap * GEN ** (2 ** (cap_depth + 1)), flags * GEN ** (2 ** cap_depth), eqw, queries, tabs, counts[0], odd_g, GEN ** (n_queries - 1), zeros, base, folds, leaf_cells, depth - cap_depth)
    # A batch node's binding reads the opening back (pcs deviation): the paths' runs, in position order from
    # links[g], their shape, and the cap.
    if rec != 0:
        rec[GEN ** REC_LINKS] = links
        rec[GEN ** REC_DISTINCT] = distinct_g
        rec[GEN ** REC_PATH] = GEN ** (depth - cap_depth)
        rec[GEN ** REC_TIE] = GEN ** (4 * (depth - cap_depth) + 3 + (depth - cap_depth) // QW)
        rec[GEN ** REC_CAP] = cap
        rec[GEN ** REC_FLAGS] = flags
        rec[GEN ** REC_CAP_DEPTH] = GEN ** cap_depth
        rec[GEN ** REC_BASE] = base
        rec[GEN ** REC_FOLDS] = GEN ** folds
        rec[GEN ** REC_LEAF] = GEN ** leaf_cells
        if const(base == 1):
            rec[GEN ** REC_ZEROS] = zeros
        else:
            rec[GEN ** REC_ZEROS] = 1
    level_repeats(queries, GEN ** n_queries / distinct_g, GEN ** (n_queries - 1))"#,
    ),
    (
        r#"def open_stacked(m_idx: Const, rate_sel, fs0, target, commit_root_0, commit_root_1, g_total, cursor, tabs, g_squares):"#,
        r#"def open_stacked(m_idx: Const, rate_sel, fs0, target, commit_root_0, commit_root_1, g_total, cursor, tabs, g_squares, bind):"#,
    ),
    (
        r#"            rate = StackBuf(8)
            root_a, cursor = fs_next_cell(rate, 0, cursor)"#,
        r#"            rate = StackBuf(8)
            # Where the next level's root, a digest of 32 bytes, sits in the stream: a batch node's binding lays the
            # front's bytes out by it (pcs deviation).
            if bind != 0:
                next_rec = bind * GEN ** (BIND_HEAD + BIND_REC * (lvl + 1))
                next_rec[GEN ** REC_ROOT] = cursor
            root_a, cursor = fs_next_cell(rate, 0, cursor)"#,
    ),
    (
        r#"        root_0, root_1, lam_pow = match(log(rate_sel), range(0, LIG_N_RATES), lambda r: level_queries(lam, fold_challenges * GEN ** folds_off, hs, lvl_queries, zeros, tabs, LIG_QUERIES"#,
        r#"        rec = bind * GEN ** (BIND_HEAD + BIND_REC * lvl)
        root_0, root_1, lam_pow = match(log(rate_sel), range(0, LIG_N_RATES), lambda r: level_queries(lam, fold_challenges * GEN ** folds_off, hs, lvl_queries, zeros, tabs, rec, LIG_QUERIES"#,
    ),
    (
        r#"    total = inner_chain * GEN ** (2 * last)
    return total[GEN ** 1], point, point1, total[GEN ** 0] + ood_inner, yr_at_tail
"#,
        r#"    total = inner_chain * GEN ** (2 * last)
    if bind != 0:
        bind[GEN ** BIND_LEVELS] = GEN ** n_levels
    return total[GEN ** 1], point, point1, total[GEN ** 0] + ood_inner, yr_at_tail, cursor
"#,
    ),
    (
        r#"def verify_sub(pi_0, pi_1, iv_0, iv_1, g_squares, defer_out):"#,
        r#"def verify_sub(pi_0, pi_1, iv_0, iv_1, g_squares, defer_out, bind):"#,
    ),
    (
        r#"    sumcheck_target, point, point1, inner_total, yr_at_tail = match(log(size_sel), range(0, LIG_N_LOG_SIZES), lambda m_idx: open_stacked(m_idx, rate_sel, fs_out, target, commit_root_0, commit_root_1, g_total, cursor, tabs, g_squares))"#,
        r#"    sumcheck_target, point, point1, inner_total, yr_at_tail, end = match(log(size_sel), range(0, LIG_N_LOG_SIZES), lambda m_idx: open_stacked(m_idx, rate_sel, fs_out, target, commit_root_0, commit_root_1, g_total, cursor, tabs, g_squares, bind))
    # Where the front ends: what a batch node's binding hashes of it (pcs deviation).
    if bind != 0:
        bind[GEN ** BIND_END] = end / stream
        bind[GEN ** BIND_STREAM] = stream"#,
    ),
];

/// `text` with every edit applied; panics on an edit whose old text does not stand exactly once.
pub(super) fn apply(text: &str) -> String {
    let mut text = text.to_string();
    for (k, (old, new)) in EDITS.iter().enumerate() {
        let found = text.matches(old).count();
        assert_eq!(found, 1, "binding edit {k} finds its text {found} times in upstream's verifier");
        text = text.replacen(old, new, 1);
    }
    text
}
