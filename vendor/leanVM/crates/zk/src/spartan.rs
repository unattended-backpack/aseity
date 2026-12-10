//! A zero-knowledge Spartan over `E`: the outer proof that a rank-one system holds.
//!
//! The rows form the cube `{0,1}^l`, row `x = sum_i x_i 2^i`, variable 0 bound first. It proves
//! `sum_x eq(tau, x) F(x) = 0` for `F = A~ * B~ + C~`, the rows' products, in characteristic two, and ends in two
//! linear claims, which the caller discharges by opening its own commitment:
//!
//! - the row claim: `sum_x eq(r, x) (A_x + gamma B_x + gamma^2 C_x) = a + gamma b + gamma^2 c`;
//! - the mask claim: the mask `g` at the sumcheck's point.
//!
//! # Zero knowledge
//!
//! - The mask is `g(X) = g_c + sum_j (g_j0 + g_j1 X_j) X_j`, of degree two in each variable, as `F` is.
//! - Each round's sent coefficients carry `alpha` times the round's own fresh `(g_j0, g_j1)`.
//! - The mask's sum is hidden by `g_c`.
//! - The final `(a, b, c)` are hidden by two dummy rows whose fresh operands sit in rows of their own.
//!
//! This is the eq-weighted MLE-check of the Binius64 construction, as upstream's `riscv-exploration` builds it.

use primitives::transcript::ProverState;
use verifier::{E, Transcript, VerifierError, grinding_bits};

use crate::{eq_table, to_e, to_f};

/// The claim the rows' sides take at the sumcheck's point, three sides batched by `gamma`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowClaim {
    pub point: Vec<E>,
    pub gamma: E,
    pub value: E,
}

/// The claim the mask takes at the sumcheck's point: its inner product with `weight` is `value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskClaim {
    /// `[1, r_0, r_0^2, r_1, r_1^2, ...]`, so that the mask's inner product with it is `g(r)`.
    pub weight: Vec<E>,
    pub value: E,
}

/// What the outer proof leaves to the caller's opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub rows: RowClaim,
    pub mask: MaskClaim,
}

/// The mask's coefficients over `l` variables: `[g_c, g_00, g_01, g_10, g_11, ...]`.
pub const fn mask_len(log_rows: usize) -> usize {
    1 + 2 * log_rows
}

/// The variables of a system of `n_rows` rows: at least one.
pub const fn log_rows(n_rows: usize) -> usize {
    let log = n_rows.next_power_of_two().trailing_zeros() as usize;
    if log == 0 { 1 } else { log }
}

/// The grinds before `tau` (the zerocheck is degree `l` in it), `alpha` (degree one) and `gamma` (degree two).
fn tau_bits(l: usize) -> u32 {
    grinding_bits(l as u128)
}
const ALPHA_DEGREE: u128 = 1;
const GAMMA_DEGREE: u128 = 2;

/// Prove that the sides `[A z, B z, C z]` satisfy `A z * B z = C z`, with the mask the caller committed.
///
/// Sides that do not satisfy the rows give a proof the verifier refuses.
///
/// # Panics
///
/// Panics on sides of unequal length, or a mask of the wrong length.
pub fn prove(ps: &mut ProverState, sides: [Vec<E>; 3], mask: &[E]) -> Claims {
    let n_rows = sides[0].len();
    assert!(sides.iter().all(|s| s.len() == n_rows), "three sides of one height");
    let l = log_rows(n_rows);
    assert_eq!(mask.len(), mask_len(l), "a mask of the system's size");
    let [mut az, mut bz, mut cz] = sides.map(|mut s| {
        s.resize(1 << l, E::ZERO);
        s
    });
    let (g_c, g) = (mask[0], mask[1..].as_chunks::<2>().0);

    ps.grind(tau_bits(l));
    let tau: Vec<E> = (0..l).map(|_| to_e(ps.sample())).collect();
    // sum_j tau_j g_j(1): the mask's share of the variables still free.
    let mut suffix = tau
        .iter()
        .zip(g)
        .fold(E::ZERO, |acc, (&t, &[g0, g1])| acc + t * (g0 + g1));
    ps.add_scalar(to_f(g_c + suffix));
    ps.grind(grinding_bits(ALPHA_DEGREE));
    let alpha = to_e(ps.sample());

    // g_c + sum_{j<i} g_j(r_j) r_j: the mask's share of the variables bound.
    let mut prefix = g_c;
    let mut r = Vec::with_capacity(l);
    for (i, &[g0, g1]) in g.iter().enumerate() {
        // Round i: the variable's own mask term leaves the suffix.
        suffix += tau[i] * (g0 + g1);
        let eq = eq_table(&tau[i + 1..]);
        let mut coeffs = [E::ZERO; 3];
        let pairs = az
            .as_chunks::<2>()
            .0
            .iter()
            .zip(bz.as_chunks::<2>().0)
            .zip(cz.as_chunks::<2>().0);
        for (((a, b), c), &e) in pairs.zip(&eq) {
            // The pair's line in the variable, A * B + C at X: constant, linear and square coefficients.
            let (da, db) = (a[0] + a[1], b[0] + b[1]);
            coeffs[0] += e * (a[0] * b[0] + c[0]);
            coeffs[1] += e * (a[0] * db + da * b[0] + c[0] + c[1]);
            coeffs[2] += e * da * db;
        }
        coeffs[0] += alpha * (prefix + suffix);
        coeffs[1] += alpha * g0;
        coeffs[2] += alpha * g1;
        ps.add_round_poly(&coeffs.map(to_f), true);
        let ri = to_e(ps.sample());
        prefix += (g0 + g1 * ri) * ri;
        for table in [&mut az, &mut bz, &mut cz] {
            fold_low(table, ri);
        }
        r.push(ri);
    }

    let [a, b, c] = [az[0], bz[0], cz[0]];
    ps.add_scalars(&[a, b, c].map(to_f));
    ps.grind(grinding_bits(GAMMA_DEGREE));
    let gamma = to_e(ps.sample());
    let weight = mask_weight(&r);
    let value = mask.iter().zip(&weight).map(|(&g, &w)| g * w).sum();
    Claims {
        rows: RowClaim {
            point: r,
            gamma,
            value: a + gamma * (b + gamma * c),
        },
        mask: MaskClaim { weight, value },
    }
}

/// Read the outer Spartan of a system of `n_rows` rows: the claims it leaves are what the caller checks.
pub fn verify(t: &mut Transcript, n_rows: usize) -> Result<Claims, VerifierError> {
    let l = log_rows(n_rows);
    t.grind_check(tau_bits(l))?;
    let tau = t.samples(l);
    let s_g = t.next_scalar()?;
    t.grind_check(grinding_bits(ALPHA_DEGREE))?;
    let alpha = t.sample();
    // The system's sum is zero, so the claim is the mask's alone.
    let mut s = alpha * s_g;
    let mut r = Vec::with_capacity(l);
    for &tau_i in &tau {
        let coeffs = t.sumcheck_round_poly(3, s, Some(tau_i))?;
        let ri = t.sample();
        s = coeffs.iter().rev().fold(E::ZERO, |acc, &c| acc * ri + c);
        r.push(ri);
    }
    let abc = t.next_scalars(3)?;
    let (a, b, c) = (abc[0], abc[1], abc[2]);
    // s = F(r) + alpha g(r), so g(r) = (s + a b + c) / alpha. `alpha` is zero with probability 2^-128.
    let mask = (s + a * b + c) * alpha.inv();
    t.grind_check(grinding_bits(GAMMA_DEGREE))?;
    let gamma = t.sample();
    Ok(Claims {
        rows: RowClaim {
            point: r.clone(),
            gamma,
            value: a + gamma * (b + gamma * c),
        },
        mask: MaskClaim {
            weight: mask_weight(&r),
            value: mask,
        },
    })
}

/// `[1, r_0, r_0^2, r_1, r_1^2, ...]`.
fn mask_weight(r: &[E]) -> Vec<E> {
    let mut weight = Vec::with_capacity(mask_len(r.len()));
    weight.push(E::ONE);
    for &ri in r {
        weight.extend([ri, ri.square()]);
    }
    weight
}

/// Bind a table's lowest variable to `r`.
fn fold_low(table: &mut Vec<E>, r: E) {
    let half = table.len() / 2;
    for k in 0..half {
        table[k] = table[2 * k] + r * (table[2 * k] + table[2 * k + 1]);
    }
    table.truncate(half);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use verifier::Digest;

    fn random(rng: &mut StdRng) -> E {
        E::new(rng.random(), rng.random())
    }

    fn sides(rng: &mut StdRng, n: usize) -> [Vec<E>; 3] {
        let a: Vec<E> = (0..n).map(|_| random(rng)).collect();
        let b: Vec<E> = (0..n).map(|_| random(rng)).collect();
        let c = a.iter().zip(&b).map(|(&x, &y)| x * y).collect();
        [a, b, c]
    }

    fn run(sides: [Vec<E>; 3], mask: &[E]) -> (Claims, Vec<u8>) {
        let mut ps = ProverState::new([0; 4], [0; 4]);
        let claims = prove(&mut ps, sides, mask);
        (claims, ps.into_proof())
    }

    fn check(n_rows: usize, proof: &[u8]) -> Result<Claims, VerifierError> {
        let mut t = Transcript::new(proof, Digest([0; 32]), Digest([0; 32]), true);
        let claims = verify(&mut t, n_rows)?;
        t.finish()?;
        Ok(claims)
    }

    fn holds(claims: &Claims, sides: &[Vec<E>; 3], mask: &[E]) -> bool {
        let e = eq_table(&claims.rows.point);
        let g = claims.rows.gamma;
        let rows: E = (0..sides[0].len())
            .map(|x| e[x] * (sides[0][x] + g * (sides[1][x] + g * sides[2][x])))
            .sum();
        let mask_value: E = mask.iter().zip(&claims.mask.weight).map(|(&m, &w)| m * w).sum();
        rows == claims.rows.value && mask_value == claims.mask.value
    }

    #[test]
    fn honest_claims_hold() {
        let mut rng = StdRng::seed_from_u64(1);
        let s = sides(&mut rng, 300);
        let mask: Vec<E> = (0..mask_len(log_rows(300))).map(|_| random(&mut rng)).collect();
        let (proved, proof) = run(s.clone(), &mask);
        let verified = check(300, &proof).unwrap();
        assert_eq!(proved, verified);
        assert!(holds(&verified, &s, &mask));
    }

    #[test]
    fn an_unsatisfied_row_fails_a_claim() {
        let mut rng = StdRng::seed_from_u64(2);
        let mut s = sides(&mut rng, 300);
        s[2][7] += E::ONE;
        let mask: Vec<E> = (0..mask_len(log_rows(300))).map(|_| random(&mut rng)).collect();
        let (_, proof) = run(s.clone(), &mask);
        let claims = check(300, &proof).unwrap();
        assert!(!holds(&claims, &s, &mask));
    }

    /// One system, two masks: no scalar but the final `(a, b, c)` repeats, which the dummy rows hide.
    #[test]
    fn every_round_scalar_moves_with_the_mask() {
        let mut rng = StdRng::seed_from_u64(4);
        let s = sides(&mut rng, 300);
        let l = log_rows(300);
        let mut mask = || (0..mask_len(l)).map(|_| random(&mut rng)).collect::<Vec<E>>();
        let (m1, m2) = (mask(), mask());
        let (_, first) = run(s.clone(), &m1);
        let (_, second) = run(s, &m2);
        // A grind's nonce is small, and two proofs may well find the same one: only the scalars count.
        let nonce = |chunk: &[u8]| chunk[4..].iter().all(|&b| b == 0);
        let n = first.len() / 16;
        for i in 0..n - 3 {
            let (x, y) = (&first[16 * i..16 * (i + 1)], &second[16 * i..16 * (i + 1)]);
            assert!(nonce(x) || x != y, "scalar {i}");
        }
    }
}
