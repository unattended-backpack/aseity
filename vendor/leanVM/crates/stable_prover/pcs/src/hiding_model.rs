//! The rank checker for a hiding level-0 commitment (Annex F's `sec:pcs-zk`, adapted to affine folds).
//!
//! A model of level 0 alone, built on the real fold (`G + (alpha + beta X) F`, `crate::xmul`) and the real novel basis
//! (`crate::whir_induce`). Each committed lane is a message of `2^kappa` words of `K` plus, if it is padded, `npad`
//! random padding coefficients on `What_kappa(X + s)`, `s = e_(kappa + rate)` the first basis element past the domain.
//! Some lanes carry data; the random lanes carry uniform messages.
//!
//! With every challenge fixed, everything level 0 reveals in a zero-knowledge proof, its *view*, is linear in the data
//! and the randomness:
//!
//! - the commit-time OOD answer, the committed message's multilinear at `z_0`;
//! - after the lane fold, the folded message's low part `f1` (the next level's message, which every later message is
//!   a function of), its high part `phi`, and the folded padding `pf`;
//! - every committed lane's symbol at each queried column.
//!
//! The lane rounds before the fold travel under one-time-pad keys and are not part of the view. The view hides the
//! data exactly when every change of data can be matched by a change of randomness: `rank(B) = rank([B | A d])` for
//! every data vector `d`, `A` and `B` the view's maps from data and from randomness, over `K`.

use primitives::field::{F64, F128};
use primitives::multilinear::eq_table;
use rand::{Rng, SeedableRng, rngs::StdRng};
use verifier::Subspace;

use crate::whir_induce::novel_basis_at;
use crate::xmul::x_at;

/// Level 0 folds this many lane bits.
const FOLDS: usize = 6;
const LANES: usize = 1 << FOLDS;

/// A level-0 layout: which lanes carry data, which are random, which are padded, and the code.
#[derive(Clone, Debug)]
pub(crate) struct Shape {
    pub kappa: usize,
    pub log_inv_rate: usize,
    pub npad: usize,
    pub queries: usize,
    pub data: Vec<usize>,
    pub random: Vec<usize>,
    pub padded: Vec<usize>,
}

impl Shape {
    fn data_len(&self) -> usize {
        self.data.len() << self.kappa
    }

    fn rand_len(&self) -> usize {
        (self.random.len() << self.kappa) + self.padded.len() * self.npad
    }

    /// Every lane that is not identically zero.
    fn committed(&self) -> Vec<usize> {
        let mut v: Vec<usize> = self
            .data
            .iter()
            .chain(&self.random)
            .chain(&self.padded)
            .copied()
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }
}

/// The verifier's challenges, fixed.
#[derive(Clone, Debug)]
pub(crate) struct Challenges {
    pub z0: Vec<F128>,
    pub folds: Vec<(F128, F128)>,
    pub queries: Vec<usize>,
}

impl Challenges {
    pub(crate) fn random(shape: &Shape, rng: &mut impl Rng) -> Self {
        let domain = 1usize << (shape.kappa + shape.log_inv_rate);
        let mut queries = Vec::new();
        while queries.len() < shape.queries {
            let q = rng.random_range(0..domain);
            if !queries.contains(&q) {
                queries.push(q);
            }
        }
        Self {
            z0: (0..shape.kappa + FOLDS).map(|_| rng.random()).collect(),
            folds: (0..FOLDS).map(|_| (rng.random(), rng.random())).collect(),
            queries,
        }
    }
}

/// `X_c(x)` from `what[i] = What_i(x)`.
fn novel_at(c: usize, what: &[F64]) -> F64 {
    (0..usize::BITS as usize)
        .filter(|&i| (c >> i) & 1 == 1)
        .map(|i| what[i])
        .product()
}

/// The affine fold of `FOLDS` lane bits, lowest first: lanes `2m` (`F`) and `2m + 1` (`G`) become
/// `G + alpha F + beta X F`, one coefficient longer.
fn fold_lanes(mut lanes: Vec<Vec<F128>>, folds: &[(F128, F128)]) -> Vec<F128> {
    for &(alpha, beta) in folds {
        lanes = lanes
            .chunks(2)
            .map(|pair| {
                let (f, g) = (&pair[0], &pair[1]);
                let len = f.len().max(g.len()) + 1;
                (0..len)
                    .map(|c| {
                        let at = |v: &[F128]| v.get(c).copied().unwrap_or(F128::ZERO);
                        at(g) + alpha * at(f) + beta * x_at(f, c)
                    })
                    .collect()
            })
            .collect();
    }
    assert_eq!(lanes.len(), 1);
    lanes.pop().unwrap()
}

/// One affine fold round of the lanes: pairs `(2m, 2m + 1)` become `G + alpha F + beta X F`.
fn fold_once(lanes: &[Vec<F128>], alpha: F128, beta: F128) -> Vec<Vec<F128>> {
    lanes
        .chunks(2)
        .map(|pair| {
            let (f, g) = (&pair[0], &pair[1]);
            (0..f.len().max(g.len()) + 1)
                .map(|c| {
                    let at = |v: &[F128]| v.get(c).copied().unwrap_or(F128::ZERO);
                    at(g) + alpha * at(f) + beta * x_at(f, c)
                })
                .collect()
        })
        .collect()
}

/// What the model computes from one input: the view and, for the consistency test, each lane's polynomial.
pub(crate) struct Run {
    pub view: Vec<F64>,
    /// The folded message `f1 | phi` and the folded padding `pf`, as `E` coefficients.
    pub folded: Vec<F128>,
    pub pf: Vec<F128>,
    /// Per committed lane and query, the lane's symbol.
    pub symbols: Vec<Vec<F64>>,
    /// `What_kappa(s)`.
    pub shift: F64,
}

fn limbs(v: &mut Vec<F64>, x: F128) {
    let [lo, hi] = x.to_limbs();
    v.extend([F64(lo), F64(hi)]);
}

/// The view of `(data, rand)` under `ch`.
pub(crate) fn run(shape: &Shape, ch: &Challenges, data: &[F64], rand: &[F64]) -> Run {
    let (kappa, npad) = (shape.kappa, shape.npad);
    let len = 1usize << kappa;
    assert_eq!(data.len(), shape.data_len());
    assert_eq!(rand.len(), shape.rand_len());
    let mut messages = vec![vec![F64::ZERO; len]; LANES];
    for (i, &u) in shape.data.iter().enumerate() {
        messages[u].copy_from_slice(&data[i * len..][..len]);
    }
    for (i, &u) in shape.random.iter().enumerate() {
        messages[u].copy_from_slice(&rand[i * len..][..len]);
    }
    let pad_base = shape.random.len() * len;
    let mut pads = vec![vec![F64::ZERO; npad]; LANES];
    for (i, &u) in shape.padded.iter().enumerate() {
        pads[u].copy_from_slice(&rand[pad_base + i * npad..][..npad]);
    }

    let mut view = Vec::new();
    // The commit-time OOD answer: the committed message (lane-major, lane `u` holding stack words `u 2^kappa ..`).
    let eq = eq_table(&ch.z0);
    let ood: F128 = messages.iter().flatten().zip(&eq).map(|(&m, &e)| e.mul_base(m)).sum();
    limbs(&mut view, ood);

    // The fold of the messages and of the paddings.
    let lift = |v: &Vec<F64>| v.iter().map(|&k| F128::from(k)).collect::<Vec<F128>>();
    let folded = fold_lanes(messages.iter().map(lift).collect(), &ch.folds);
    let pf = fold_lanes(pads.iter().map(lift).collect(), &ch.folds);
    for &x in &folded {
        limbs(&mut view, x);
    }
    for &x in &pf {
        limbs(&mut view, x);
    }

    // The queried columns: lane `u` at `x` is `M_u(x) + What_kappa(x + s) R_u(x)`.
    let rate_bits = kappa + shape.log_inv_rate;
    let subspace = Subspace::new(kappa);
    let shift = novel_basis_at(&Subspace::new(kappa), 1 << rate_bits)[kappa];
    let mut symbols = Vec::new();
    for &u in &shape.committed() {
        let mut lane = Vec::new();
        for &q in &ch.queries {
            let what = novel_basis_at(&subspace, q);
            let m: F64 = (0..len).map(|c| messages[u][c] * novel_at(c, &what)).sum();
            let r: F64 = (0..npad).map(|j| pads[u][j] * novel_at(j, &what)).sum();
            let s = m + pad_factor(what[kappa] + shift, shape.kappa + shape.log_inv_rate, q) * r;
            view.push(s);
            lane.push(s);
        }
        symbols.push(lane);
    }
    Run {
        view,
        folded,
        pf,
        symbols,
        shift,
    }
}

/// The padding's factor at domain point `x`: `What_kappa(x + s) (x + s)^6`, given `What_kappa(x + s)`, `s` the point
/// `2^(kappa + rate)`. The cofactor `(x + s)^6` lifts every nonzero multiple of the factor to degree `2^kappa + 6` or
/// more, past the folded message and its high part, so the folded padding the prover sends is the only one that
/// verifies; `s` outside the domain keeps the factor nonzero at every domain point.
pub(crate) fn pad_factor(what_shifted: F64, rate_bits: usize, x: usize) -> F64 {
    let xs = F64(x as u64) + F64(1 << rate_bits);
    let x2 = xs * xs;
    what_shifted * x2 * x2 * x2
}

/// The rank over `K` of `columns`, by Gaussian elimination.
pub(crate) fn rank(mut columns: Vec<Vec<F64>>) -> usize {
    let rows = columns.first().map_or(0, Vec::len);
    let mut rank = 0;
    for row in 0..rows {
        let Some(pivot) = (rank..columns.len()).find(|&c| !columns[c][row].is_zero()) else {
            continue;
        };
        columns.swap(rank, pivot);
        let inv = columns[rank][row].inv();
        let p = columns[rank].clone();
        for (c, col) in columns.iter_mut().enumerate() {
            if c != rank && !col[row].is_zero() {
                let factor = col[row] * inv;
                for (x, &y) in col.iter_mut().zip(&p) {
                    *x += factor * y;
                }
            }
        }
        rank += 1;
    }
    rank
}

/// The outcome of one check: the rank of the randomness's map, and for each of `trials` random data vectors whether
/// its view lies in that span. `groups` names the view's parts and their row ranges, for diagnosis.
#[derive(Debug)]
pub(crate) struct Verdict {
    pub view_len: usize,
    pub rand_rank: usize,
    pub hidden: bool,
    /// The parts whose rows alone already leak.
    pub leaking: Vec<&'static str>,
}

pub(crate) fn check(shape: &Shape, ch: &Challenges, trials: usize, rng: &mut impl Rng) -> Verdict {
    let zero_data = vec![F64::ZERO; shape.data_len()];
    let zero_rand = vec![F64::ZERO; shape.rand_len()];
    let b: Vec<Vec<F64>> = (0..shape.rand_len())
        .map(|i| {
            let mut r = zero_rand.clone();
            r[i] = F64::ONE;
            run(shape, ch, &zero_data, &r).view
        })
        .collect();
    let view_len = b.first().map_or(0, Vec::len);
    let len = 1usize << shape.kappa;
    let groups: [(&'static str, std::ops::Range<usize>); 5] = {
        let ood = 0..2;
        let f1 = 2..2 + 2 * len;
        let phi = f1.end..f1.end + 2 * FOLDS;
        let pf = phi.end..phi.end + 2 * (shape.npad + FOLDS);
        let cols = pf.end..view_len;
        [("ood", ood), ("f1", f1), ("phi", phi), ("pf", pf), ("columns", cols)]
    };
    let rand_rank = rank(b.clone());
    let mut hidden = true;
    let mut leaking = Vec::new();
    for _ in 0..trials {
        let d: Vec<F64> = (0..shape.data_len()).map(|_| rng.random()).collect();
        let ad = run(shape, ch, &d, &zero_rand).view;
        let mut with = b.clone();
        with.push(ad.clone());
        if rank(with) != rand_rank {
            hidden = false;
            let pairs: Vec<(&'static str, Vec<usize>)> = {
                let mut v: Vec<(&'static str, Vec<usize>)> =
                    groups.iter().map(|(n, r)| (*n, r.clone().collect())).collect();
                for i in 0..groups.len() {
                    for j in i + 1..groups.len() {
                        let name: &'static str = Box::leak(format!("{}+{}", groups[i].0, groups[j].0).into_boxed_str());
                        v.push((name, groups[i].1.clone().chain(groups[j].1.clone()).collect()));
                    }
                }
                v
            };
            for (name, rows) in &pairs {
                let restrict = |v: &Vec<F64>| rows.iter().map(|&i| v[i]).collect::<Vec<F64>>();
                let sub: Vec<Vec<F64>> = b.iter().map(restrict).collect();
                let r = rank(sub.clone());
                let mut with = sub;
                with.push(restrict(&ad));
                if rank(with) != r && !leaking.contains(name) {
                    leaking.push(*name);
                }
            }
        }
    }
    Verdict {
        view_len,
        rand_rank,
        hidden,
        leaking,
    }
}

pub(crate) fn seeded(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(kappa: usize, npad: usize, queries: usize) -> Shape {
        Shape {
            kappa,
            log_inv_rate: 1,
            npad,
            queries,
            data: Vec::new(),
            random: Vec::new(),
            padded: Vec::new(),
        }
    }

    /// The model's own consistency: folding a column's symbols with `(alpha + beta x)` gives the folded message plus
    /// `What_kappa(x + s)` times the folded padding at `x`, the correction the verifier applies.
    #[test]
    fn folded_columns_match_the_folded_polynomials() {
        let mut rng = seeded(1);
        let mut shape = base(4, 6, 5);
        shape.data = (0..LANES).collect();
        shape.padded = (0..LANES).collect();
        let ch = Challenges::random(&shape, &mut rng);
        let data: Vec<F64> = (0..shape.data_len()).map(|_| rng.random()).collect();
        let rand: Vec<F64> = (0..shape.rand_len()).map(|_| rng.random()).collect();
        let r = run(&shape, &ch, &data, &rand);
        let subspace = Subspace::new(shape.kappa + 1);
        for (qi, &q) in ch.queries.iter().enumerate() {
            let mut vals: Vec<F128> = r.symbols.iter().map(|lane| F128::from(lane[qi])).collect();
            for &(alpha, beta) in &ch.folds {
                vals = vals
                    .chunks(2)
                    .map(|p| p[1] + (alpha + beta.mul_base(F64(q as u64))) * p[0])
                    .collect();
            }
            let what = novel_basis_at(&subspace, q);
            let at = |p: &[F128]| -> F128 { p.iter().enumerate().map(|(c, &v)| v.mul_base(novel_at(c, &what))).sum() };
            let factor = pad_factor(what[shape.kappa] + r.shift, shape.kappa + shape.log_inv_rate, q);
            let want = at(&r.folded) + at(&r.pf).mul_base(factor);
            assert_eq!(vals, [want], "query {q}");
        }
    }

    /// Every layout worth comparing, printed. `cargo test -p stable_pcs --release hiding_model::tests::explore
    /// -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn explore() {
        let mut rng = seeded(7);
        let (kappa, q) = (4usize, 6usize);
        let range = |a: usize, b: usize| (a..b).collect::<Vec<_>>();
        for n in [8usize, 32, 56] {
            let layouts: Vec<(&str, Vec<usize>)> = vec![
                ("padding only", vec![]),
                ("4 after data", range(n, n + 4)),
                ("4 at the top", range(60, 64)),
                ("8 after data", range(n, n + 8)),
                ("4 after data + 4 at the top", [range(n, n + 4), range(60, 64)].concat()),
            ];
            for (name, random) in layouts {
                if random.iter().any(|&u| u < n) {
                    continue;
                }
                for npad in [q + 2, 2 * q + 4] {
                    let mut shape = base(kappa, npad, q);
                    shape.data = range(0, n);
                    shape.random = random.clone();
                    shape.padded = [range(0, n), random.clone()].concat();
                    let ch = Challenges::random(&shape, &mut rng);
                    let v = check(&shape, &ch, 3, &mut rng);
                    println!(
                        "data {n:2} | {name:28} | npad {npad:2} | view {:4} rank {:4} | hidden {} {:?}",
                        v.view_len, v.rand_rank, v.hidden, v.leaking
                    );
                }
            }
        }
    }

    /// Random lanes at the bottom, lane 0 included, and the data above them.
    #[test]
    #[ignore]
    fn explore_bottom() {
        let mut rng = seeded(11);
        let (kappa, q) = (4usize, 6usize);
        let range = |a: usize, b: usize| (a..b).collect::<Vec<_>>();
        let layouts: Vec<(&str, Vec<usize>)> = vec![
            ("lane 0", vec![0]),
            ("lanes 0, 1", range(0, 2)),
            ("lanes 0..3", range(0, 3)),
            ("lanes 0..4", range(0, 4)),
            ("lanes 0..8", range(0, 8)),
        ];
        for (name, random) in layouts {
            for n in [8usize, 32, 60] {
                let top = 64usize.min(random.len() + n);
                let data = range(random.len(), top);
                let npad = q + 2;
                let mut shape = base(kappa, npad, q);
                shape.data = data.clone();
                shape.random = random.clone();
                shape.padded = [random.clone(), data].concat();
                let ch = Challenges::random(&shape, &mut rng);
                let v = check(&shape, &ch, 3, &mut rng);
                println!(
                    "{name:12} | data {:2} | view {:4} rank {:4} | hidden {} {:?}",
                    shape.data.len(),
                    v.view_len,
                    v.rand_rank,
                    v.hidden,
                    v.leaking
                );
            }
        }
    }

    /// Random sets with no common zero bit: the data contiguous from lane `first`, the random lanes around it.
    #[test]
    #[ignore]
    fn explore_spread() {
        let mut rng = seeded(13);
        let (kappa, q) = (4usize, 6usize);
        let sets: Vec<(&str, Vec<usize>)> = vec![
            ("0, 63", vec![0, 63]),
            ("0, 1, 63", vec![0, 1, 63]),
            ("0, 62, 63", vec![0, 62, 63]),
            ("0, 1, 62, 63", vec![0, 1, 62, 63]),
            ("0, 1, 2, 61, 62, 63", vec![0, 1, 2, 61, 62, 63]),
            ("0, 1, 2, 3, 60, 61, 62, 63", vec![0, 1, 2, 3, 60, 61, 62, 63]),
        ];
        for (name, random) in sets {
            for n in [8usize, 32, 0] {
                let free: Vec<usize> = (0..64).filter(|u| !random.contains(u)).collect();
                let n = if n == 0 { free.len() } else { n };
                let data: Vec<usize> = free[..n].to_vec();
                let mut shape = base(kappa, q + 2, q);
                shape.data = data.clone();
                shape.random = random.clone();
                shape.padded = [random.clone(), data.clone()].concat();
                let ch = Challenges::random(&shape, &mut rng);
                let v = check(&shape, &ch, 3, &mut rng);
                println!(
                    "{name:28} | data {n:2} | view {:4} rank {:4} | hidden {} {:?}",
                    v.view_len, v.rand_rank, v.hidden, v.leaking
                );
            }
        }
    }

    /// `{0, 1, 63}` across sizes, rates, query counts and paddings; data on every other lane.
    #[test]
    #[ignore]
    fn robust_three_lanes() {
        let mut rng = seeded(17);
        let random = vec![0usize, 1, 63];
        let data: Vec<usize> = (2..63).collect();
        for (kappa, rate, q) in [
            (3usize, 1usize, 4usize),
            (4, 1, 10),
            (5, 1, 8),
            (5, 2, 20),
            (6, 1, 12),
            (4, 3, 24),
        ] {
            for extra in [0usize, 1, 2] {
                let npad = q + extra;
                if npad > 1 << kappa {
                    continue;
                }
                for padded_random in [true, false] {
                    let mut shape = base(kappa, npad, q);
                    shape.log_inv_rate = rate;
                    shape.data = data.clone();
                    shape.random = random.clone();
                    shape.padded = if padded_random {
                        [random.clone(), data.clone()].concat()
                    } else {
                        data.clone()
                    };
                    let mut all = true;
                    let mut leaks = Vec::new();
                    for _ in 0..3 {
                        let ch = Challenges::random(&shape, &mut rng);
                        let v = check(&shape, &ch, 2, &mut rng);
                        all &= v.hidden;
                        leaks.extend(v.leaking);
                    }
                    leaks.sort_unstable();
                    leaks.dedup();
                    println!(
                        "kappa {kappa} rate {rate} q {q:2} npad {npad:2} pad-random {padded_random:5} | hidden {all} {leaks:?}"
                    );
                }
            }
        }
    }

    /// Structured challenge families, to find the events where `{0, 1, 63}` stops hiding.
    #[test]
    #[ignore]
    fn probe_bad_challenges() {
        let mut rng = seeded(19);
        let (kappa, q) = (5usize, 8usize);
        let base_k = |rng: &mut StdRng| F128::from(rng.random::<F64>());
        for random in [vec![0usize, 1, 62, 63], vec![0, 1, 2, 61, 62, 63]] {
            let data: Vec<usize> = (16..32).collect();
            let mut shape = base(kappa, q + 2, q);
            shape.data = data.clone();
            shape.random = random.clone();
            shape.padded = [random.clone(), data].concat();
            type Tweak = fn(&mut Challenges, &mut StdRng);
            let families: Vec<(&str, Tweak)> = vec![
                ("uniform", |_, _| {}),
                ("round 1 in K", |c, r| {
                    c.folds[0] = (F128::from(r.random::<F64>()), F128::from(r.random::<F64>()))
                }),
                ("every fold in K", |c, r| {
                    for f in c.folds.iter_mut() {
                        *f = (F128::from(r.random::<F64>()), F128::from(r.random::<F64>()));
                    }
                }),
                ("beta_1 = 0", |c, _| c.folds[0].1 = F128::ZERO),
                ("every beta = 0", |c, _| {
                    c.folds.iter_mut().for_each(|f| f.1 = F128::ZERO)
                }),
                ("alpha_1 in K", |c, r| c.folds[0].0 = F128::from(r.random::<F64>())),
                ("alpha_1 / beta_1 in K", |c, r| {
                    c.folds[0].0 = c.folds[0].1.mul_base(r.random::<F64>())
                }),
                ("round 1 = E-multiple of K pair", |c, r| {
                    let zeta: F128 = r.random();
                    c.folds[0] = (zeta.mul_base(r.random::<F64>()), zeta.mul_base(r.random::<F64>()));
                }),
                ("round 2 in K", |c, r| {
                    c.folds[1] = (F128::from(r.random::<F64>()), F128::from(r.random::<F64>()))
                }),
                ("round 6 in K", |c, r| {
                    c.folds[5] = (F128::from(r.random::<F64>()), F128::from(r.random::<F64>()))
                }),
                ("alpha_1 = alpha_2 / beta_1 = beta_2", |c, _| c.folds[1] = c.folds[0]),
                ("z0 in K", |c, r| {
                    c.z0.iter_mut().for_each(|z| *z = F128::from(r.random::<F64>()))
                }),
                ("z0 lane part in K", |c, r| {
                    let n = c.z0.len();
                    c.z0[n - 6..]
                        .iter_mut()
                        .for_each(|z| *z = F128::from(r.random::<F64>()))
                }),
            ];
            let _ = base_k;
            for (name, tweak) in families {
                let mut fails = 0;
                let mut leaks = Vec::new();
                for _ in 0..3 {
                    let mut ch = Challenges::random(&shape, &mut rng);
                    tweak(&mut ch, &mut rng);
                    let v = check(&shape, &ch, 2, &mut rng);
                    if !v.hidden {
                        fails += 1;
                        leaks.extend(v.leaking);
                    }
                }
                leaks.sort_unstable();
                leaks.dedup();
                println!("{:?} | {name:36} | fails {fails}/3 {leaks:?}", random);
            }
        }
    }

    /// Data lanes `[0, n)` permuted by `XOR m` (which keeps every aligned slice aligned), every other lane random: for
    /// which `m` can any random set hide?
    #[test]
    #[ignore]
    fn explore_xor() {
        let mut rng = seeded(23);
        let (kappa, q) = (4usize, 6usize);
        for n in [16usize, 32, 48, 60] {
            let mut ok = Vec::new();
            for m in 0..64usize {
                let data: Vec<usize> = (0..n).map(|l| l ^ m).collect();
                let random: Vec<usize> = (0..64).filter(|u| !data.contains(u)).collect();
                let mut shape = base(kappa, q + 2, q);
                shape.data = data.clone();
                shape.random = random.clone();
                shape.padded = [random, data].concat();
                let ch = Challenges::random(&shape, &mut rng);
                if check(&shape, &ch, 1, &mut rng).hidden {
                    ok.push(m);
                }
            }
            println!("n {n:2} | masks that hide with every free lane random: {ok:?}");
        }
    }

    /// Data on lanes `16..16 + n`, small random sets elsewhere.
    #[test]
    #[ignore]
    fn explore_quarter() {
        let mut rng = seeded(29);
        let (kappa, q) = (4usize, 6usize);
        let sets: Vec<Vec<usize>> = vec![
            vec![0, 1, 63],
            vec![0, 1, 62, 63],
            vec![0, 1, 2, 61, 62, 63],
            vec![0, 1, 32, 63],
            vec![0, 1, 2, 3, 60, 61, 62, 63],
            vec![0, 1, 2, 4, 8, 32, 63],
        ];
        for random in sets {
            let mut line = format!("{random:?}:");
            for n in [16usize, 8, 1] {
                let data: Vec<usize> = (16..16 + n).collect();
                let mut shape = base(kappa, q + 2, q);
                shape.data = data.clone();
                shape.random = random.clone();
                shape.padded = [random.clone(), data].concat();
                let mut all = true;
                for _ in 0..2 {
                    let ch = Challenges::random(&shape, &mut rng);
                    all &= check(&shape, &ch, 2, &mut rng).hidden;
                }
                line += &format!(" n{n}={all}");
            }
            println!("{line}");
        }
    }

    /// The chosen layout: data on lanes `16..32`, random lanes `{0, 1, 2, 61, 62, 63}`, every committed lane padded with
    /// `queries + 2` coefficients. It hides the whole view; the plain layout with data from lane 0 does not, whatever
    /// the random lanes, because lane 0 alone reaches the high part's top coefficient.
    #[test]
    fn the_chosen_layout_hides_and_data_on_lane_0_leaks() {
        let mut rng = seeded(31);
        let random = vec![0usize, 1, 2, 61, 62, 63];
        for (kappa, rate, q, n) in [(4usize, 1usize, 6usize, 16usize), (5, 2, 12, 9)] {
            let data: Vec<usize> = (16..16 + n).collect();
            let mut shape = base(kappa, q + 2, q);
            shape.log_inv_rate = rate;
            shape.data = data.clone();
            shape.random = random.clone();
            shape.padded = [random.clone(), data].concat();
            let ch = Challenges::random(&shape, &mut rng);
            let v = check(&shape, &ch, 2, &mut rng);
            assert!(v.hidden, "kappa {kappa}: {v:?}");

            let data: Vec<usize> = (0..n).collect();
            let random: Vec<usize> = (n..64).collect();
            let mut leaky = base(kappa, q + 2, q);
            leaky.log_inv_rate = rate;
            leaky.data = data.clone();
            leaky.random = random.clone();
            leaky.padded = [random, data].concat();
            let ch = Challenges::random(&leaky, &mut rng);
            let v = check(&leaky, &ch, 1, &mut rng);
            assert!(!v.hidden && v.leaking.contains(&"phi"), "kappa {kappa}: {v:?}");
        }
    }

    /// `Y = (X + s)^6` times `v`, in the novel basis.
    fn times_y(v: &[F64], s_point: F64) -> Vec<F64> {
        let mut out = v.to_vec();
        for _ in 0..6 {
            let mut next: Vec<F64> = (0..=out.len()).map(|c| x_at(&out, c)).collect();
            for (n, &o) in next.iter_mut().zip(&out) {
                *n += s_point * o;
            }
            out = next;
        }
        out
    }

    /// Solve `M y = b` over `K`, `M` square and given by its columns.
    fn solve(columns: &[Vec<F64>], b: &[F64]) -> Vec<F64> {
        let n = columns.len();
        let mut rows: Vec<Vec<F64>> = (0..n)
            .map(|r| (0..n).map(|c| columns[c][r]).chain([b[r]]).collect())
            .collect();
        for col in 0..n {
            let pivot = (col..n).find(|&r| !rows[r][col].is_zero()).expect("invertible");
            rows.swap(col, pivot);
            let inv = rows[col][col].inv();
            let p: Vec<F64> = rows[col].iter().map(|&x| x * inv).collect();
            for (r, row) in rows.iter_mut().enumerate() {
                if r != col && !row[col].is_zero() {
                    let f = row[col];
                    for (x, &y) in row.iter_mut().zip(&p) {
                        *x += f * y;
                    }
                }
            }
            rows[col] = p;
        }
        rows.iter().map(|r| r[n]).collect()
    }

    /// A cheating prover commits lanes outside the honest span: `What_kappa h_u`, `h_u` of degree below 6, which the
    /// code admits and no honest lane carries. After the fold the verifier's identity has exactly one solution
    /// `(pf, high)`, and it leaves a low part that differs from the honest one by `c Y (fold(h) div Y)`.
    /// The test asks whether that low part is the honest low part of one fixed `K` stack `d`, the same for every
    /// challenge: then the commitment binds to `d`, and the extra room is harmless.
    #[test]
    #[ignore]
    fn cheating_high_terms_bind_to_a_fixed_stack() {
        let mut rng = seeded(37);
        let (kappa, rate) = (4usize, 1usize);
        let len = 1usize << kappa;
        let s_point = F64(1 << (kappa + rate));
        let c = novel_basis_at(&Subspace::new(kappa), 1 << (kappa + rate))[kappa];
        // Y X_j and X_j for j < 6, as columns of length 12.
        let mut basis_cols = Vec::new();
        for j in 0..6 {
            let mut e = vec![F64::ZERO; 6];
            e[j] = F64::ONE;
            let mut y = times_y(&e, s_point);
            y.resize(12, F64::ZERO);
            basis_cols.push(y);
        }
        for j in 0..6 {
            let mut e = vec![F64::ZERO; 12];
            e[j] = F64::ONE;
            basis_cols.push(e);
        }
        let h: Vec<Vec<F128>> = (0..LANES)
            .map(|_| {
                let mut lane = vec![F128::ZERO; len + 6];
                for x in &mut lane[len..] {
                    *x = F128::from(rng.random::<F64>());
                }
                lane
            })
            .collect();
        let trials = 72;
        let mut targets: Vec<F64> = Vec::new();
        let mut honest_cols: Vec<Vec<F64>> = vec![Vec::new(); 2 * LANES * len];
        for _ in 0..trials {
            let folds: Vec<(F128, F128)> = (0..FOLDS).map(|_| (rng.random(), rng.random())).collect();
            let f = fold_lanes(h.clone(), &folds);
            assert_eq!(f.len(), len + 12);
            // Solve t = Y delta + high per limb, then low' = low(F) + c Y delta.
            let mut low: Vec<F128> = f[..len].to_vec();
            for limb in 0..2 {
                let t: Vec<F64> = f[len..].iter().map(|x| F64(x.to_limbs()[limb])).collect();
                let y = solve(&basis_cols, &t);
                let ydelta = times_y(&y[..6], s_point);
                for (i, &v) in ydelta.iter().enumerate() {
                    let add = c * v;
                    let mut l = low[i].to_limbs();
                    l[limb] ^= add.0;
                    low[i] = F128::new(l[0], l[1]);
                }
            }
            for x in &low {
                let [a, b] = x.to_limbs();
                targets.extend([F64(a), F64(b)]);
            }
            // The honest low part of a unit K stack, for every unit.
            for (k, col) in honest_cols.iter_mut().enumerate() {
                // Units over E: the first half `1`, the second half the generator `y` of E over K.
                let (unit, k) = if k < LANES * len {
                    (F128::ONE, k)
                } else {
                    (F128::new(0, 1), k - LANES * len)
                };
                let mut lanes = vec![vec![F128::ZERO; len]; LANES];
                lanes[k / len][k % len] = unit;
                let g = fold_lanes(lanes, &folds);
                for x in &g[..len] {
                    let [a, b] = x.to_limbs();
                    col.extend([F64(a), F64(b)]);
                }
            }
        }
        let base_rank = rank(honest_cols.clone());
        let mut with = honest_cols;
        with.push(targets.clone());
        let joint = rank(with);
        let zero = targets.iter().all(|x| x.is_zero());
        println!(
            "rows {} | honest rank {base_rank} | with target {joint} | target zero {zero}",
            2 * len * trials
        );
    }

    /// The low part the verifier's identity forces for the fold of cheating lanes `h` (each `What_kappa h_u` only).
    fn cheat_low(h: &[Vec<F128>], folds: &[(F128, F128)], kappa: usize, rate: usize) -> Vec<F128> {
        let len = 1usize << kappa;
        let s_point = F64(1 << (kappa + rate));
        let c = novel_basis_at(&Subspace::new(kappa), 1 << (kappa + rate))[kappa];
        let mut basis_cols = Vec::new();
        for j in 0..6 {
            let mut e = vec![F64::ZERO; 6];
            e[j] = F64::ONE;
            let mut y = times_y(&e, s_point);
            y.resize(12, F64::ZERO);
            basis_cols.push(y);
        }
        for j in 0..6 {
            let mut e = vec![F64::ZERO; 12];
            e[j] = F64::ONE;
            basis_cols.push(e);
        }
        let f = fold_lanes(h.to_vec(), folds);
        let mut low: Vec<F128> = f[..len].to_vec();
        for limb in 0..2 {
            let t: Vec<F64> = f[len..].iter().map(|x| F64(x.to_limbs()[limb])).collect();
            let y = solve(&basis_cols, &t);
            for (i, &v) in times_y(&y[..6], s_point).iter().enumerate() {
                let mut l = low[i].to_limbs();
                l[limb] ^= (c * v).0;
                low[i] = F128::new(l[0], l[1]);
            }
        }
        low
    }

    /// The claim the level-0 rounds force, given the claim function after the last round: each round's claim, as a
    /// polynomial in `(alpha, beta)`, must lie in `span(1, alpha, beta, alpha^2, alpha beta)` (asserted at a sixth
    /// point), and the previous claim is then its `1` coefficient plus its `alpha` coefficient.
    /// The claim after the last round, as a function of every round's `(alpha, beta)`.
    type ClaimAt<'a> = &'a dyn Fn(&[(F128, F128)]) -> F128;

    fn implied_claim(done: &mut Vec<(F128, F128)>, last: ClaimAt, rng: &mut StdRng) -> F128 {
        if done.len() == FOLDS {
            return last(done);
        }
        let at = |a: F128, b: F128, done: &mut Vec<(F128, F128)>, rng: &mut StdRng| {
            done.push((a, b));
            let v = implied_claim(done, last, rng);
            done.pop();
            v
        };
        let a = F64(0x1234_5678_9abc_def1);
        let (z, o, ae) = (F128::ZERO, F128::ONE, F128::from(a));
        let v00 = at(z, z, done, rng);
        let v01 = at(z, o, done, rng);
        let v10 = at(o, z, done, rng);
        let va0 = at(ae, z, done, rng);
        let v11 = at(o, o, done, rng);
        let c1 = v00;
        let cb = v01 + c1;
        let p = v10 + c1;
        let q = va0 + c1;
        // c_a + c_aa = p, a c_a + a^2 c_aa = q.
        let ca = (p.mul_base(a * a) + q).mul_base((a * (a + F64::ONE)).inv());
        let caa = p + ca;
        let cab = v11 + c1 + ca + cb + caa;
        let (ra, rb): (F128, F128) = (rng.random(), rng.random());
        let vr = at(ra, rb, done, rng);
        assert_eq!(
            vr,
            c1 + ca * ra + cb * rb + caa * ra * ra + cab * ra * rb,
            "round {} leaves the form",
            done.len()
        );
        c1 + ca
    }

    /// Whether the claim a cheating commitment forces is `<W, d>` for one `K` stack `d`: for unit weights `W` on one
    /// stack word, the forced claim must lie in `K`, and it must be linear in `W`.
    #[test]
    #[ignore]
    fn cheating_high_terms_force_a_k_linear_claim() {
        let mut rng = seeded(41);
        let (kappa, rate) = (4usize, 1usize);
        let len = 1usize << kappa;
        let h: Vec<Vec<F128>> = (0..LANES)
            .map(|_| {
                // An honest message in the low coefficients, the cheating `h` above them.
                (0..len + 6)
                    .map(|_| F128::from(rng.random::<F64>()))
                    .collect::<Vec<_>>()
            })
            .collect();
        // `<W'(alpha), low'>`, `W'` the weight interpolated at the alphas over the lane bits, lowest first.
        let forced = |w: &Vec<Vec<F128>>, rng: &mut StdRng| {
            let last = |ch: &[(F128, F128)]| -> F128 {
                let mut w = w.clone();
                for &(alpha, _) in ch {
                    w = w
                        .chunks(2)
                        .map(|p| p[0].iter().zip(&p[1]).map(|(&a, &b)| a + alpha * (a + b)).collect())
                        .collect();
                }
                let low = cheat_low(&h, ch, kappa, rate);
                w[0].iter().zip(&low).map(|(&a, &b)| a * b).sum()
            };
            implied_claim(&mut Vec::new(), &last, rng)
        };
        let unit = |k: usize| {
            let mut w = vec![vec![F128::ZERO; len]; LANES];
            w[k / len][k % len] = F128::ONE;
            w
        };
        let mut values = Vec::new();
        for k in [0usize, 1, 15, 16, 100, 255, 600, 1023] {
            let v = forced(&unit(k), &mut rng);
            println!(
                "word {k:3}: forced claim {:?} in K: {} | equals the message word: {}",
                v.to_limbs(),
                v.to_limbs()[1] == 0,
                v == h[k / len][k % len]
            );
            values.push((k, v));
        }
        let (k1, k2) = (values[2].0, values[5].0);
        let r: F128 = rng.random();
        let mut w = unit(k1);
        w[k2 / len][k2 % len] = r;
        let lin = forced(&w, &mut rng);
        println!("linear: {}", lin == values[2].1 + r * values[5].1);
    }

    /// The layout H1 as the prover builds it: data on lanes `16..32`, the six random lanes, all 64 lanes padded.
    fn h1(kappa: usize, rate: usize, q: usize) -> Shape {
        Shape {
            kappa,
            log_inv_rate: rate,
            npad: q + 2,
            queries: q,
            data: (16..32).collect(),
            random: vec![0, 1, 2, 61, 62, 63],
            padded: (0..LANES).collect(),
        }
    }

    /// The Merkle paths reveal the digests of unopened rows. They hide in the random-oracle model while each unopened
    /// row keeps min-entropy given the view: appending one unopened row (64 symbols) to the view must raise the
    /// randomness's rank by `d`, so the row is uniform on a coset of a `d`-dimensional space, `64 d` bits.
    #[test]
    #[ignore]
    fn unopened_rows_keep_min_entropy() {
        let mut rng = seeded(43);
        for (kappa, rate, q) in [(5usize, 1usize, 8usize), (5, 2, 12), (6, 1, 12)] {
            let shape = h1(kappa, rate, q);
            let ch = Challenges::random(&shape, &mut rng);
            let domain = 1usize << (kappa + rate);
            let extra = (0..domain).find(|x| !ch.queries.contains(x)).unwrap();
            let mut more = ch.clone();
            more.queries.push(extra);
            let mut wider = shape.clone();
            wider.queries += 1;
            let span = |shape: &Shape, ch: &Challenges| {
                let zero_data = vec![F64::ZERO; shape.data_len()];
                let cols: Vec<Vec<F64>> = (0..shape.rand_len())
                    .map(|i| {
                        let mut r = vec![F64::ZERO; shape.rand_len()];
                        r[i] = F64::ONE;
                        run(shape, ch, &zero_data, &r).view
                    })
                    .collect();
                rank(cols)
            };
            let (before, after) = (span(&shape, &ch), span(&wider, &more));
            println!(
                "kappa {kappa} rate {rate} q {q}: an unopened row adds rank {} (min-entropy {} bits)",
                after - before,
                64 * (after - before)
            );
        }
    }

    /// Structured challenges against H1, round by round, and structured queries.
    #[test]
    #[ignore]
    fn probe_h1() {
        let mut rng = seeded(47);
        let (kappa, rate, q) = (5usize, 1usize, 8usize);
        let shape = h1(kappa, rate, q);
        let k = |r: &mut StdRng| F128::from(r.random::<F64>());
        let mut report = |name: String, tweak: &dyn Fn(&mut Challenges, &mut StdRng)| {
            let mut fails = 0;
            let mut leaks = Vec::new();
            for _ in 0..2 {
                let mut ch = Challenges::random(&shape, &mut rng);
                tweak(&mut ch, &mut rng);
                let v = check(&shape, &ch, 2, &mut rng);
                if !v.hidden {
                    fails += 1;
                    leaks.extend(v.leaking);
                }
            }
            leaks.sort_unstable();
            leaks.dedup();
            println!("{name:28} | fails {fails}/2 {leaks:?}");
        };
        report("uniform".into(), &|_, _| {});
        for i in 0..FOLDS {
            report(format!("round {} alpha in K", i + 1), &|c, r| c.folds[i].0 = k(r));
            report(format!("round {} beta in K", i + 1), &|c, r| c.folds[i].1 = k(r));
            report(format!("round {} alpha/beta in K", i + 1), &|c, r| {
                c.folds[i].0 = c.folds[i].1.mul_base(r.random::<F64>())
            });
            report(format!("round {} both in K", i + 1), &|c, r| c.folds[i] = (k(r), k(r)));
            report(format!("round {} beta = 0", i + 1), &|c, _| c.folds[i].1 = F128::ZERO);
        }
        report("every fold in K".into(), &|c, r| {
            c.folds.iter_mut().for_each(|f| *f = (k(r), k(r)))
        });
        report("z0 in K".into(), &|c, r| c.z0.iter_mut().for_each(|z| *z = k(r)));
        report("queries in S_kappa".into(), &|c, r| {
            let mut v: Vec<usize> = Vec::new();
            while v.len() < c.queries.len() {
                let x = r.random_range(0..1usize << kappa);
                if !v.contains(&x) {
                    v.push(x);
                }
            }
            c.queries = v;
        });
        report("queries in S_4".into(), &|c, r| {
            let mut v: Vec<usize> = Vec::new();
            while v.len() < c.queries.len() {
                let x = r.random_range(0..16usize);
                if !v.contains(&x) {
                    v.push(x);
                }
            }
            c.queries = v;
        });
        report("queries in s + S_4".into(), &|c, r| {
            let mut v: Vec<usize> = Vec::new();
            while v.len() < c.queries.len() {
                let x = (1usize << (kappa + rate - 1)) | r.random_range(0..16usize);
                if !v.contains(&x) {
                    v.push(x);
                }
            }
            c.queries = v;
        });
    }

    /// H1 with the cofactor across sizes, rates, padding lengths and fills.
    #[test]
    #[ignore]
    fn sweep_h1() {
        let mut rng = seeded(53);
        for (kappa, rate, q) in [(4usize, 1usize, 6usize), (5, 1, 8), (5, 2, 14), (6, 1, 12), (6, 3, 10)] {
            for slack in [1usize, 2] {
                let mut line = format!("kappa {kappa} rate {rate} q {q:2} npad q+{slack}:");
                for n in [1usize, 8, 16] {
                    let mut shape = h1(kappa, rate, q);
                    shape.npad = q + slack;
                    shape.data = (16..16 + n).collect();
                    let ch = Challenges::random(&shape, &mut rng);
                    let v = check(&shape, &ch, 2, &mut rng);
                    line += &format!(
                        " n{n}={}",
                        if v.hidden {
                            "hides".to_string()
                        } else {
                            format!("{:?}", v.leaking)
                        }
                    );
                }
                println!("{line}");
            }
        }
    }

    /// The 64 lane messages of `(data, rand)`, as `run` lays them out.
    fn messages(shape: &Shape, data: &[F64], rand: &[F64]) -> Vec<Vec<F64>> {
        let len = 1usize << shape.kappa;
        let mut m = vec![vec![F64::ZERO; len]; LANES];
        for (i, &u) in shape.data.iter().enumerate() {
            m[u].copy_from_slice(&data[i * len..][..len]);
        }
        for (i, &u) in shape.random.iter().enumerate() {
            m[u].copy_from_slice(&rand[i * len..][..len]);
        }
        m
    }

    /// The opening's clear level-0 messages for the weight `w` (per lane, its low coefficients): the target `<w, M>`,
    /// then each round's table `[<W_0, G>, <W_0 + W_1, F>, <W_0, X F>, <W_1, X F>]`, as limbs.
    fn clear_tables(shape: &Shape, ch: &Challenges, m: &[Vec<F64>], w: &[Vec<F128>]) -> Vec<F64> {
        let len = 1usize << shape.kappa;
        let mut out = Vec::new();
        let mut lanes: Vec<Vec<F128>> = m.iter().map(|l| l.iter().map(|&k| F128::from(k)).collect()).collect();
        let mut w = w.to_vec();
        let ip = |a: &[F128], b: &[F128]| a.iter().zip(b).map(|(&x, &y)| x * y).sum::<F128>();
        let target: F128 = lanes.iter().zip(&w).map(|(l, w)| ip(w, &l[..len])).sum();
        limbs(&mut out, target);
        for &(alpha, beta) in &ch.folds {
            let mut t = [F128::ZERO; 4];
            for (pair, wp) in lanes.chunks(2).zip(w.chunks(2)) {
                let (f, g, w0, w1) = (&pair[0], &pair[1], &wp[0], &wp[1]);
                let xf: Vec<F128> = (0..len).map(|c| x_at(f, c)).collect();
                let w01: Vec<F128> = w0.iter().zip(w1).map(|(&a, &b)| a + b).collect();
                t[0] += ip(w0, &g[..len]);
                t[1] += ip(&w01, &f[..len]);
                t[2] += ip(w0, &xf);
                t[3] += ip(w1, &xf);
            }
            for x in t {
                limbs(&mut out, x);
            }
            lanes = fold_once(&lanes, alpha, beta);
            w = w
                .chunks(2)
                .map(|p| p[0].iter().zip(&p[1]).map(|(&a, &b)| a + alpha * (a + b)).collect())
                .collect();
        }
        out
    }

    /// More of the view, as a function of `(data, rand)`.
    type Extra<'a> = &'a dyn Fn(&[F64], &[F64]) -> Vec<F64>;

    /// The rank criterion over `run`'s view plus `extra(data, rand)`.
    fn hidden_with(shape: &Shape, ch: &Challenges, extra: Extra, rng: &mut StdRng) -> bool {
        let view = |d: &[F64], r: &[F64]| [run(shape, ch, d, r).view, extra(d, r)].concat();
        let zero_data = vec![F64::ZERO; shape.data_len()];
        let zero_rand = vec![F64::ZERO; shape.rand_len()];
        let b: Vec<Vec<F64>> = (0..shape.rand_len())
            .map(|i| {
                let mut r = zero_rand.clone();
                r[i] = F64::ONE;
                view(&zero_data, &r)
            })
            .collect();
        let base = rank(b.clone());
        (0..2).all(|_| {
            let d: Vec<F64> = (0..shape.data_len()).map(|_| rng.random()).collect();
            let mut with = b.clone();
            with.push(view(&d, &zero_rand));
            rank(with) == base
        })
    }

    /// The key commitment's opening sends its level-0 messages in the clear. With its weight on the data lanes alone
    /// they leak; with the commit-time OOD's weight batched in, or a mask weight on the random lanes, they may not.
    #[test]
    #[ignore]
    fn clear_opening_tables() {
        let mut rng = seeded(59);
        for (layout, kappa, rate, q) in [("H1", 5usize, 1usize, 8usize), ("all free lanes random", 5, 1, 8)] {
            let mut shape = h1(kappa, rate, q);
            if layout != "H1" {
                shape.random = (0..LANES).filter(|u| !shape.data.contains(u)).collect();
            }
            let len = 1usize << kappa;
            let ch = Challenges::random(&shape, &mut rng);
            let claim: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    (0..len)
                        .map(|_| {
                            if shape.data.contains(&u) {
                                rng.random()
                            } else {
                                F128::ZERO
                            }
                        })
                        .collect()
                })
                .collect();
            let eq = eq_table(&ch.z0);
            let lambda: F128 = rng.random();
            let with_ood: Vec<Vec<F128>> = (0..LANES)
                .map(|u| (0..len).map(|c| claim[u][c] + lambda * eq[u * len + c]).collect())
                .collect();
            let mask: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    (0..len)
                        .map(|_| {
                            if shape.random.contains(&u) {
                                rng.random()
                            } else {
                                F128::ZERO
                            }
                        })
                        .collect()
                })
                .collect();
            let alpha: F128 = rng.random();
            let masked: Vec<Vec<F128>> = (0..LANES)
                .map(|u| (0..len).map(|c| claim[u][c] + alpha * mask[u][c]).collect())
                .collect();
            let variants: [(&str, &Vec<Vec<F128>>); 3] = [
                ("claim alone", &claim),
                ("claim + lambda eq(z0)", &with_ood),
                ("claim + alpha mask", &masked),
            ];
            for (name, w) in variants {
                let extra = |d: &[F64], r: &[F64]| {
                    let m = messages(&shape, d, r);
                    clear_tables(&shape, &ch, &m, w)
                };
                let full = hidden_with(&shape, &ch, &extra, &mut rng);
                // The tables alone, the target dropped, and the first round alone.
                let no_target = |d: &[F64], r: &[F64]| extra(d, r)[2..].to_vec();
                let round1 = |d: &[F64], r: &[F64]| extra(d, r)[2..10].to_vec();
                let last = |d: &[F64], r: &[F64]| extra(d, r)[42..].to_vec();
                println!(
                    "{layout:22} kappa {kappa} rate {rate}: {name:24} hidden {full} | no target {} | round 1 {} | round 6 {}",
                    hidden_with(&shape, &ch, &no_target, &mut rng),
                    hidden_with(&shape, &ch, &round1, &mut rng),
                    hidden_with(&shape, &ch, &last, &mut rng)
                );
            }
        }
    }

    /// The key commitment's layout K1: data on lanes `16..31`, lane 31 the claim's own randomness (Spartan's dummies
    /// and mask live inside the claimed region), every other lane random. The opening's weight is the claim's plus
    /// `alpha eq(zeta, .)` on the random lanes, whose sum `s` is sent in the clear before `alpha`: the target, `s` and
    /// every level-0 table must hide the data.
    #[test]
    #[ignore]
    fn key_commitment_k1() {
        let mut rng = seeded(61);
        for (kappa, rate, q) in [(5usize, 1usize, 8usize)] {
            let mut shape = h1(kappa, rate, q);
            shape.data = (16..31).collect();
            shape.random = (0..LANES).filter(|u| !shape.data.contains(u)).collect();
            let len = 1usize << kappa;
            let ch = Challenges::random(&shape, &mut rng);
            let zeta: Vec<F128> = (0..kappa + FOLDS).map(|_| rng.random()).collect();
            let eqz = eq_table(&zeta);
            let in_claim = |u: usize| (16..32).contains(&u);
            let claim: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    (0..len)
                        .map(|_| if in_claim(u) { rng.random() } else { F128::ZERO })
                        .collect()
                })
                .collect();
            let eq_mask: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    (0..len)
                        .map(|c| if in_claim(u) { F128::ZERO } else { eqz[u * len + c] })
                        .collect()
                })
                .collect();
            let random_mask: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    (0..len)
                        .map(|_| if in_claim(u) { F128::ZERO } else { rng.random() })
                        .collect()
                })
                .collect();
            let alpha: F128 = rng.random();
            let per_lane_points: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    if in_claim(u) {
                        return vec![F128::ZERO; len];
                    }
                    let z: Vec<F128> = (0..kappa).map(|_| rng.random()).collect();
                    eq_table(&z)
                })
                .collect();
            let gammas: Vec<F128> = (0..LANES).map(|_| rng.random()).collect();
            let low_eq = eq_table(&zeta[..kappa]);
            let per_lane_scalars: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    (0..len)
                        .map(|c| if in_claim(u) { F128::ZERO } else { gammas[u] * low_eq[c] })
                        .collect()
                })
                .collect();
            for (mname, mask) in [
                ("eq mask", &eq_mask),
                ("random mask", &random_mask),
                ("eq per lane", &per_lane_points),
                ("gamma_u eq", &per_lane_scalars),
            ] {
                let weight: Vec<Vec<F128>> = (0..LANES)
                    .map(|u| (0..len).map(|c| claim[u][c] + alpha * mask[u][c]).collect())
                    .collect();
                {
                    let with_s = true;
                    let extra = |d: &[F64], r: &[F64]| {
                        let m = messages(&shape, d, r);
                        let mut v = Vec::new();
                        if with_s {
                            let s: F128 = (0..LANES)
                                .flat_map(|u| (0..len).map(move |c| (u, c)))
                                .map(|(u, c)| mask[u][c].mul_base(m[u][c]))
                                .sum();
                            limbs(&mut v, s);
                        }
                        v.extend(clear_tables(&shape, &ch, &m, &weight));
                        v
                    };
                    let tables_only = |d: &[F64], r: &[F64]| extra(d, r)[if with_s { 4 } else { 2 }..].to_vec();
                    println!(
                        "K1 kappa {kappa} rate {rate} q {q}: {mname:12} s shown {with_s:5} | all {} | tables only {}",
                        hidden_with(&shape, &ch, &extra, &mut rng),
                        hidden_with(&shape, &ch, &tables_only, &mut rng)
                    );
                }
            }
        }
    }

    /// The key commitment's opening as the code builds it: layout K1 with the slots on every data lane `16..32`,
    /// every other lane random, and the batched weight `W = claim + lambda U + lambda^2 eq(z_0, .)`,
    /// `U = sum_u gamma^u [lane = u] eq(zeta, low)` over the random lanes, whose sum `s` is sent before `lambda`.
    ///
    /// The claim's value is public (the verifier computes it from the outer Spartan's clear messages), so the slots
    /// are hidden given it: for slots in the kernel of the claim's weight, the view (the commit-time OOD answer, the
    /// folded messages, the opened columns, `s` and every level-0 table) lies in the span of the random lanes' views.
    #[test]
    fn the_key_opening_hides_the_slots_given_the_claim() {
        let mut rng = seeded(67);
        // The control: with H1's six random lanes the same view leaks the slots, so the check has teeth.
        // The weight as the code makes it: slot `s` is the word pair `(c0, c1)`, weighed `(w_s, w_s y)`, and the slots
        // past those a proof uses weigh nothing. Generic and structured weights, all slots used and 40% of them.
        let y = F128::from_limbs([0, 1]);
        // `slices`: the weight of an execution opened this way, eq claims on aligned slices of the data batched by
        // powers of a challenge (8, 32, 64 and 128 words), beside key slots on the rest. `ring` adds the ring switch's
        // weight on words 128 to 256, `sum_k c_k eq(r^(2^k), x)` (`verifier::ring_switch::ring_weight`).
        for (k1, structured, slices, ring, used, kappa, rate, q) in [
            (true, false, false, false, 1.0, 5usize, 1usize, 8usize),
            (true, false, false, false, 1.0, 5, 2, 12),
            (true, true, false, false, 1.0, 5, 1, 8),
            (true, true, false, false, 0.4, 5, 1, 8),
            (true, true, false, false, 0.4, 5, 2, 12),
            (true, true, true, false, 0.1, 5, 1, 8),
            (true, true, true, false, 0.1, 5, 2, 12),
            (true, true, true, true, 0.1, 5, 1, 8),
            (true, true, true, true, 0.1, 5, 2, 12),
            (false, false, false, false, 1.0, 5, 1, 8),
            (false, true, true, false, 0.1, 5, 1, 8),
            (false, true, true, true, 0.1, 5, 1, 8),
        ] {
            let mut shape = h1(kappa, rate, q);
            shape.data = (16..32).collect();
            if k1 {
                shape.random = (0..LANES).filter(|u| !shape.data.contains(u)).collect();
            }
            let len = 1usize << kappa;
            let ch = Challenges::random(&shape, &mut rng);
            let in_claim = |u: usize| (16..32).contains(&u);
            let n_slots = 16 * len / 2;
            let used_slots = (n_slots as f64 * used) as usize;
            let slot_weights: Vec<F128> = (0..n_slots)
                .map(|s| if s < used_slots { rng.random() } else { F128::ZERO })
                .collect();
            // Slices at 256 words on, each `(log size, offset)`, batched by powers of `batch`.
            let batch: F128 = rng.random();
            let slice_weight = |word: usize| -> F128 {
                let mut scale = F128::ONE;
                let mut w = F128::ZERO;
                for (log, offset) in [(3usize, 256usize), (5, 288), (6, 320), (7, 384)] {
                    if (offset..offset + (1 << log)).contains(&word) {
                        let point: Vec<F128> = (0..log)
                            .map(|i| F128::from_limbs([(word * 7 + i) as u64 | 1, 3]))
                            .collect();
                        w += scale * eq_table(&point)[word - offset];
                    }
                    scale *= batch;
                }
                w
            };
            // The ring weight over its 128 words: 64 Frobenius-twisted eq tables, each times a coefficient.
            let ring_table: Vec<F128> = {
                let mut r: Vec<F128> = (0..7).map(|_| rng.random()).collect();
                let mut table = vec![F128::ZERO; 128];
                for _ in 0..64 {
                    let c: F128 = rng.random();
                    for (t, e) in table.iter_mut().zip(eq_table(&r)) {
                        *t += c * e;
                    }
                    r.iter_mut().for_each(|x| *x = *x * *x);
                }
                table
            };
            let claim: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    (0..len)
                        .map(|c| {
                            if !in_claim(u) {
                                F128::ZERO
                            } else if ring && (128..256).contains(&((u - 16) * len + c)) {
                                ring_table[(u - 16) * len + c - 128]
                            } else if slices && (u - 16) * len + c >= 256 {
                                slice_weight((u - 16) * len + c)
                            } else if structured {
                                let word = (u - 16) * len + c;
                                let w = slot_weights[word / 2];
                                if word.is_multiple_of(2) { w } else { w * y }
                            } else {
                                rng.random()
                            }
                        })
                        .collect()
                })
                .collect();
            let (zeta, gamma, lambda): (Vec<F128>, F128, F128) =
                ((0..kappa).map(|_| rng.random()).collect(), rng.random(), rng.random());
            let low_eq = eq_table(&zeta);
            let ood_eq = eq_table(&ch.z0);
            let mut gamma_u = F128::ONE;
            let mut mask = vec![vec![F128::ZERO; len]; LANES];
            for (u, lane) in mask.iter_mut().enumerate() {
                if !in_claim(u) {
                    *lane = low_eq.iter().map(|&e| gamma_u * e).collect();
                }
                gamma_u *= gamma;
            }
            let weight: Vec<Vec<F128>> = (0..LANES)
                .map(|u| {
                    (0..len)
                        .map(|c| claim[u][c] + lambda * mask[u][c] + lambda * lambda * ood_eq[u * len + c])
                        .collect()
                })
                .collect();
            let view = |d: &[F64], r: &[F64]| {
                let m = messages(&shape, d, r);
                let mut v = run(&shape, &ch, d, r).view;
                let s: F128 = (0..LANES)
                    .flat_map(|u| (0..len).map(move |c| (u, c)))
                    .map(|(u, c)| mask[u][c].mul_base(m[u][c]))
                    .sum();
                limbs(&mut v, s);
                v.extend(clear_tables(&shape, &ch, &m, &weight));
                v
            };
            // The claim's value, two K-linear functionals of the slots.
            let zero_rand = vec![F64::ZERO; shape.rand_len()];
            let value = |d: &[F64]| -> [F64; 2] {
                let m = messages(&shape, d, &zero_rand);
                let v: F128 = (0..LANES)
                    .flat_map(|u| (0..len).map(move |c| (u, c)))
                    .map(|(u, c)| claim[u][c].mul_base(m[u][c]))
                    .sum();
                v.to_limbs().map(F64)
            };
            let n = shape.data_len();
            let unit = |i: usize| {
                let mut d = vec![F64::ZERO; n];
                d[i] = F64::ONE;
                d
            };
            let (vj, vk) = (value(&unit(0)), value(&unit(1)));
            let det = vj[0] * vk[1] + vk[0] * vj[1];
            assert_ne!(det, F64::ZERO, "two slots span the claim's value");
            let in_kernel = |rng: &mut StdRng| {
                let mut d: Vec<F64> = (0..n).map(|_| rng.random()).collect();
                let [a, b] = value(&d);
                let x = (a * vk[1] + vk[0] * b) * det.inv();
                let y = (vj[0] * b + a * vj[1]) * det.inv();
                d[0] += x;
                d[1] += y;
                assert_eq!(value(&d), [F64::ZERO; 2]);
                d
            };
            let zero_data = vec![F64::ZERO; n];
            let basis: Vec<Vec<F64>> = (0..shape.rand_len())
                .map(|i| {
                    let mut r = zero_rand.clone();
                    r[i] = F64::ONE;
                    view(&zero_data, &r)
                })
                .collect();
            let base = rank(basis.clone());
            let hidden = (0..2).all(|_| {
                let mut with = basis.clone();
                with.push(view(&in_kernel(&mut rng), &zero_rand));
                rank(with) == base
            });
            assert_eq!(
                hidden, k1,
                "kappa {kappa} rate {rate}, K1 {k1}, structured {structured}, ring {ring}, used {used}"
            );
        }
    }

    /// A zero-knowledge proof's hidden opening reveals the claim level 0's rounds leave, `<w, f1>` over the folded
    /// lane's low part for the folded weight `w`. With it in the view, layout H1 still hides the data, for a generic
    /// `w`.
    #[test]
    fn the_revealed_claim_keeps_the_data_hidden() {
        let mut rng = seeded(71);
        for (kappa, rate, q) in [(5usize, 1usize, 8usize), (5, 2, 12)] {
            let shape = h1(kappa, rate, q);
            let ch = Challenges::random(&shape, &mut rng);
            let w: Vec<F128> = (0..1usize << kappa).map(|_| rng.random()).collect();
            let revealed = |d: &[F64], r: &[F64]| {
                let folded = run(&shape, &ch, d, r).folded;
                let claim: F128 = w.iter().zip(&folded).map(|(&a, &b)| a * b).sum();
                let mut v = Vec::new();
                limbs(&mut v, claim);
                v
            };
            assert!(
                hidden_with(&shape, &ch, &revealed, &mut rng),
                "kappa {kappa} rate {rate}"
            );
        }
    }
}
