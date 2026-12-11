//! The guest's single opening (`open_stacked` with `LIG_HIDING`, and `guests/zk.py`'s terminal weight) against the
//! native one (`pcs::open_zk`, `verifier::verify_zk_opening`), on a stack shaped as an execution's: point claims and a
//! ring claim on the data, a claim on the key region, the commit-time OOD and the mask.

mod guest;

use guest::{program_zk, words};
use lean_vm_core::cpu::execute;
use pcs::{RingSwitchOpen, StackClaim, commit_zk, open_zk, ring_challenges};
use primitives::field::{F64, F128};
use primitives::multilinear::{eq_table, mle_eval_par};
use primitives::transcript::ProverState;
use rand::{Rng, SeedableRng, rngs::StdRng};
use verifier::{Digest, E, ZK_KEY_LOG};

const MAIN: &str = r#"    stream = HeapBuf(M2_STREAM)
    ood_z = HeapBuf(M2_LOG_N)
    msg = HeapBuf(69)
    mapc = HeapBuf(16)
    kv = HeapBuf(1)
    zg = HeapBuf(M2_ZG)
    sb = HeapBuf(1)
    pts = HeapBuf(M2_POINTS)
    g_squares = exponent_tables()
    tabs = g_squares * GEN ** WIN_TAB_AT
    hint_witness(stream[0:M2_STREAM], "stream")
    hint_witness(pts[0:M2_POINTS], "points")
    sp = StackBuf(KECCAK_STATE)
    keccak([0, 0], [0, 0], sp, tail=[DS_SEED, 0, 0, 0], len=68)
    cursor = stream
    # The commitment: its root, then the OOD sample after its grind.
    rate = StackBuf(8)
    root0, cursor = fs_next(rate, 0, cursor)
    root1, cursor = fs_next(rate, 1, cursor)
    sp, z0, cursor = fs_grind_squeeze(sp, rate, 2, cursor, tabs, OOD_GRIND_BITS)
    f0, f1, f2, f3, f4 = squeeze_point_from(sp[0], sp[1], sp[2], sp[3], sp[4], z0, ood_z, M2_LOG_N)
    # The OOD value, the four claims' values and the 64 slices; the map's challenges after their grind.
    first, pw, f0, f1, f2, f3, f4, cursor = opening_message(f0, f1, f2, f3, f4, cursor, msg, 69, 1)
    grind_check(pw, tabs, BATCH_GRIND_BITS)
    f0, f1, f2, f3, f4 = squeeze_point_from(f0, f1, f2, f3, f4, first, mapc, 16)
    # The key region's value; after a grind, zeta and gamma; the mask's sum; after a grind, lambda.
    first, pw, f0, f1, f2, f3, f4, cursor = opening_message(f0, f1, f2, f3, f4, cursor, kv, 1, 1)
    grind_check(pw, tabs, BATCH_GRIND_BITS)
    f0, f1, f2, f3, f4 = squeeze_point_from(f0, f1, f2, f3, f4, first, zg, M2_ZG)
    lam, pw, f0, f1, f2, f3, f4, cursor = opening_message(f0, f1, f2, f3, f4, cursor, sb, 1, 1)
    grind_check(pw, tabs, BATCH_GRIND_BITS)
    l2 = lam * lam
    l3 = l2 * lam
    l4 = l3 * lam
    l5 = l4 * lam
    l6 = l5 * lam
    l7 = l6 * lam
    ring_t = ring_switch_target(msg * GEN ** 5, mapc)
    target = ring_t + lam * msg[GEN ** 1] + l2 * msg[GEN ** 2] + l3 * msg[GEN ** 3] + l4 * msg[GEN ** 4]
    target = target + l5 * msg[GEN ** 0] + l6 * kv[GEN ** 0] + l7 * sb[GEN ** 0]
    claim, point, point1, glued, yr = open_stacked(M2_MIDX, GEN ** M2_RATE_SEL, f0, f1, f2, f3, f4, target, root0, root1, GEN ** M2_PLACED, cursor, tabs, g_squares)
    # The terminal weight, claim by claim in the batch's order.
    w = zk_eq_above(point, point1, M2_RING_IDX, M2_RV, M2_LOG_N) * zk_ring_weight(pts * GEN ** M2_RING_AT, point, mapc, M2_RV)
    w = w + lam * zk_eq_above(point, point1, M2_IDX0, M2_V0, M2_LOG_N) * zk_eq(pts, point, M2_V0)
    w = w + l2 * zk_eq_above(point, point1, M2_IDX1, M2_V1, M2_LOG_N) * zk_eq(pts * GEN ** M2_AT1, point, M2_V1)
    w = w + l3 * zk_eq_above(point, point1, M2_IDX2, M2_V2, M2_LOG_N) * zk_eq(pts * GEN ** M2_AT2, point, M2_V2)
    w = w + l4 * zk_eq_above(point, point1, M2_IDX3, M2_V3, M2_LOG_N) * zk_eq(pts * GEN ** M2_AT3, point, M2_V3)
    w = w + l5 * zk_eq(ood_z, point, M2_LOG_N)
    w = w + l6 * zk_eq_above(point, point1, M2_KEY_IDX, M2_KV, M2_LOG_N) * zk_eq(pts * GEN ** M2_KEY_AT, point, M2_KV)
    w = w + l7 * zk_mask_weight(zg, point, point1, M2_MU)
    assert (w + glued) * yr == claim
    return
"#;

fn to_e(x: F128) -> E {
    let [c0, c1] = x.to_limbs();
    E::new(c0, c1)
}

/// The 64 bit slices of `q` at `point`.
fn bit_slices(q: &[F64], point: &[F128]) -> Vec<F128> {
    let eq = eq_table(point);
    (0..64)
        .map(|i| {
            q.iter()
                .zip(&eq)
                .filter(|(w, _)| w.0 >> i & 1 == 1)
                .map(|(_, &e)| e)
                .sum()
        })
        .collect()
}

struct Instance {
    log_n: usize,
    rate: usize,
    proof: Vec<u8>,
    /// `(offset in the data, point)` of each point claim, then the ring claim's.
    claims: Vec<(usize, Vec<F128>)>,
    ring: (usize, Vec<F128>),
    key_offset: usize,
    key_point: Vec<F128>,
}

/// A single opening of a stack of `2^log_n` words, as `pcs`'s hiding tests make it, the key region's weight
/// `eq(key_point, .)`: proved, and checked natively.
fn instance(log_n: usize, rate: usize, seed: u64) -> Instance {
    let mut rng = StdRng::seed_from_u64(seed);
    let data_log = log_n - verifier::HIDING_GROWTH_LOG;
    let d = data_log - 1;
    let point = |vars: usize, rng: &mut StdRng| (0..vars).map(|_| rng.random()).collect::<Vec<F128>>();
    let claims = vec![
        (0, point(d, &mut rng)),
        (0, point(d - 3, &mut rng)),
        (7 << (d - 3), point(d - 3, &mut rng)),
        (1 << 5, point(5, &mut rng)),
    ];
    let ring = (1usize << (d - 3), point(d - 3, &mut rng));
    let key_len = 1usize << ZK_KEY_LOG;
    let key_offset = (1usize << data_log) - key_len;
    let mut data: Vec<F64> = (0..1usize << d).map(|_| F64(rng.random())).collect();
    data.resize(key_offset, F64::ZERO);
    data.extend((0..key_len).map(|_| F64(rng.random())));
    let key_point = point(ZK_KEY_LOG, &mut rng);
    let key_value = mle_eval_par(&data[key_offset..], &key_point);

    let mut ps = ProverState::new([0; 4], [0; 4]);
    let committed = commit_zk(&mut ps, &data, data_log, rate, &mut rng);
    let values: Vec<F128> = claims
        .iter()
        .map(|(o, p)| mle_eval_par(&data[*o..][..1 << p.len()], p))
        .collect();
    ps.add_scalars(&values);
    ps.add_scalars(&bit_slices(&data[ring.0..][..1 << ring.1.len()], &ring.1));
    let challenges = ring_challenges(&mut ps);
    ps.add_scalar(key_value);
    let stack_claims: Vec<StackClaim> = claims
        .iter()
        .map(|(offset, low_point)| StackClaim {
            offset: *offset,
            low_point: low_point.clone(),
        })
        .collect();
    let ring_open = RingSwitchOpen {
        offset: ring.0,
        points: vec![ring.1.clone()],
    };
    let key_eq = eq_table(&key_point);
    open_zk(
        &mut ps,
        committed,
        &stack_claims,
        &ring_open,
        &challenges,
        key_offset,
        |lambdas| key_eq.iter().map(|&e| lambdas[claims.len() + 2] * e).collect(),
    );
    let proof = ps.into_proof();
    Instance {
        log_n,
        rate,
        proof,
        claims,
        ring,
        key_offset,
        key_point,
    }
}

/// The native verifier's walk of an instance: what it read, scalars and Merkle paths.
fn native(inst: &Instance) -> verifier::Read {
    let data_log = inst.log_n - verifier::HIDING_GROWTH_LOG;
    let e = |p: &[F128]| p.iter().map(|&x| to_e(x)).collect::<Vec<E>>();
    let mut t = verifier::Transcript::new(&inst.proof, Digest([0; 32]), Digest([0; 32]), true);
    let commitment = verifier::read_hiding_commitment(&mut t, data_log).unwrap();
    let values = t.next_scalars(inst.claims.len()).unwrap();
    let slices = t.next_scalars(64).unwrap();
    t.grind_check(verifier::BATCH_GRINDING_BITS).unwrap();
    let map = t.samples(16);
    let (f, g) = map.split_at(8);
    let target = verifier::ring_switch::ring_target(&slices, f, g);
    let coefficients = verifier::ring_switch::ring_coefficients(f, g);
    let key_value = t.next_scalar().unwrap();
    let points: Vec<(u64, Vec<E>)> = inst.claims.iter().map(|(o, p)| (*o as u64, e(p))).collect();
    let key_point = e(&inst.key_point);
    let n = points.len();
    let batch = |lambdas: &[E], x: &[E]| {
        let value = lambdas[0] * target
            + values.iter().zip(&lambdas[1..]).map(|(&v, &l)| v * l).sum::<E>()
            + lambdas[n + 2] * key_value;
        (value, lambdas[n + 2] * verifier::multilinear::eq_eval(&key_point, x))
    };
    let ring = (inst.ring.0 as u64, e(&inst.ring.1), coefficients);
    verifier::verify_zk_opening(
        &mut t,
        commitment,
        inst.rate,
        inst.key_offset as u64,
        ring,
        &points,
        &batch,
    )
    .unwrap();
    t.finish().unwrap()
}

/// The guest program and its hints for an instance.
/// A guest's hints: each stream's entries, by name.
type Hints = Vec<(String, Vec<Vec<F128>>)>;

fn guest(inst: &Instance) -> (isa::Program, Hints) {
    let read = native(inst);
    let map = aggregation::placeholder_map_zk(18);
    let min_log: usize = map["LIG_MIN_LOG_SIZE_PLACEHOLDER"].parse().unwrap();
    let data_offset = 1usize << (inst.log_n - verifier::HIDING_GROWTH_LOG);
    let mut points: Vec<F128> = Vec::new();
    let mut at = Vec::new();
    for (_, p) in inst.claims.iter().chain([&inst.ring]) {
        at.push(points.len());
        points.extend(p);
    }
    let key_at = points.len();
    points.extend(&inst.key_point);
    let mut extra: Vec<(&str, String)> = vec![
        ("M2_STREAM", read.scalars.len().to_string()),
        ("M2_LOG_N", inst.log_n.to_string()),
        ("M2_MU", (inst.log_n - verifier::INITIAL_FOLDING_FACTOR).to_string()),
        ("M2_ZG", (inst.log_n - verifier::INITIAL_FOLDING_FACTOR + 1).to_string()),
        ("M2_POINTS", points.len().to_string()),
        ("M2_MIDX", (inst.log_n - min_log).to_string()),
        ("M2_RATE_SEL", (inst.rate - 1).to_string()),
        ("M2_PLACED", (1usize << inst.log_n).to_string()),
        ("M2_RING_IDX", (data_offset + inst.ring.0).to_string()),
        ("M2_RV", inst.ring.1.len().to_string()),
        ("M2_RING_AT", at[4].to_string()),
        ("M2_KEY_IDX", (data_offset + inst.key_offset).to_string()),
        ("M2_KV", ZK_KEY_LOG.to_string()),
        ("M2_KEY_AT", key_at.to_string()),
    ];
    let names = [
        ("M2_IDX0", "M2_V0", "M2_AT0"),
        ("M2_IDX1", "M2_V1", "M2_AT1"),
        ("M2_IDX2", "M2_V2", "M2_AT2"),
        ("M2_IDX3", "M2_V3", "M2_AT3"),
    ];
    for (i, (idx, v, a)) in names.into_iter().enumerate() {
        let (offset, p) = &inst.claims[i];
        extra.push((idx, (data_offset + offset).to_string()));
        extra.push((v, p.len().to_string()));
        extra.push((a, at[i].to_string()));
    }
    let program = program_zk(MAIN, &extra);

    let (config, _, depth) = aggregation::whir_levels(inst.log_n, inst.rate).unwrap();
    let mut queries = config.queries.to_vec();
    queries[0] = verifier::zk_level0(inst.log_n, inst.rate).unwrap().0;
    let mut hints: Hints = vec![
        ("stream".into(), vec![words(&read.scalars)]),
        ("points".into(), vec![points]),
    ];
    for (name, entry) in aggregation::merkle_hints(&queries, &depth, 0, &read.openings) {
        match hints.iter_mut().find(|(n, _)| n == name) {
            Some((_, entries)) => entries.push(entry),
            None => hints.push((name.to_string(), vec![entry])),
        }
    }
    (program, hints)
}

#[test]
fn the_guest_single_opening_is_the_native_one() {
    let map = aggregation::placeholder_map_zk(18);
    let min_log: usize = map["LIG_MIN_LOG_SIZE_PLACEHOLDER"].parse().unwrap();
    let log_n = min_log.max(18);
    for rate in [1usize, 2] {
        let inst = instance(log_n, rate, 0x3A + rate as u64);
        let (program, hints) = guest(&inst);
        let execution = execute(&program, &hints, [F128::ZERO; 2]);
        assert!(execution.is_ok(), "log_n {log_n}, rate {rate}: {:?}", execution.err());
        assert!(execution.unwrap().unconstrained_reads.is_empty());
    }
}

/// A changed stream word (every 13th, across the commitment, the claims, the slices, the opening's rounds, high parts,
/// folded padding and OOD answers), a changed level-0 row, a changed claim point and a changed key point: each refused.
#[test]
fn a_tampered_single_opening_is_refused() {
    let map = aggregation::placeholder_map_zk(18);
    let min_log: usize = map["LIG_MIN_LOG_SIZE_PLACEHOLDER"].parse().unwrap();
    let inst = instance(min_log.max(18), 1, 0x7A);
    let (program, hints) = guest(&inst);
    assert!(execute(&program, &hints, [F128::ZERO; 2]).is_ok());
    let tampered = |name: &str, entry: usize, at: usize| {
        let mut h = hints.clone();
        let (_, entries) = h.iter_mut().find(|(n, _)| n == name).unwrap();
        entries[entry][at] += F128::ONE;
        execute(&program, &h, [F128::ZERO; 2]).is_err()
    };
    let n = hints[0].1[0].len();
    let accepted: Vec<usize> = (0..n).step_by(13).filter(|&at| !tampered("stream", 0, at)).collect();
    assert!(
        accepted.is_empty(),
        "stream words accepted when changed: {accepted:?} of {n}"
    );
    assert!(tampered("merkle_leaf_rows", 0, 0), "a level-0 row");
    assert!(tampered("merkle_leaf_rows", 0, 40), "a level-0 row's lane");
    let points = hints[1].1[0].len();
    for at in [0, 30, points - 20, points - 1] {
        assert!(tampered("points", 0, at), "point coordinate {at}");
    }
}

/// Every coefficient of level 0's folded padding, changed alone, is refused: the transcript binds it. That the guest
/// applies it to each level-0 query is the honest test's: without the correction its terminal check fails. The padding
/// follows the commitment, the claims and the batch (77 words), level 0's six rounds of four scalars
/// and a nonce, the next root and the high part; the OOD grind's nonce follows it.
#[test]
fn every_padding_coefficient_is_bound() {
    let map = aggregation::placeholder_map_zk(18);
    let min_log: usize = map["LIG_MIN_LOG_SIZE_PLACEHOLDER"].parse().unwrap();
    let log_n = min_log.max(18);
    let inst = instance(log_n, 2, 0x9D);
    let (program, hints) = guest(&inst);
    let stream = &hints[0].1[0];
    let (_, npad) = verifier::zk_level0(log_n, 2).unwrap();
    let (start, len) = (77 + 6 * 5 + 2 + 6, npad + verifier::HIDING_COFACTOR_DEGREE);
    let nonce = |x: F128| x.to_limbs()[1] == 0 && x.to_limbs()[0] < 1 << 40;
    assert!(nonce(stream[start + len]) && !nonce(stream[start]) && !nonce(stream[start + len - 1]));
    let accepted: Vec<usize> = (start..start + len)
        .filter(|&at| {
            let mut h = hints.clone();
            h[0].1[0][at] += F128::ONE;
            execute(&program, &h, [F128::ZERO; 2]).is_ok()
        })
        .collect();
    assert!(accepted.is_empty(), "padding words accepted when changed: {accepted:?}");
}
