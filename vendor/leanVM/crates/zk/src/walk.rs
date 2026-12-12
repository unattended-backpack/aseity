//! A second walk of `main`'s execution verifier, generic over [`Ops`]: plain, it is the verifier; recorded, its
//! hidden section is a graph over the keys and rows.
//!
//! It mirrors `verifier`'s `bus.rs`, `keccak.rs` and `ring_switch.rs` step for step, in the same order, reading the
//! same scalars and drawing the same challenges. Where the verifier writes `if transcript.checked() { require(..) }`,
//! this walk calls [`Ops::require_eq`] unconditionally: the plain arithmetic skips it when unchecked, and the recorder
//! records a row either way, so the record's shape never depends on the mode.

use std::collections::BTreeMap;

use verifier::bus::{BusLayout, N_TREES, bus_grinding_bits, bus_layout, framework_log_rows};
use verifier::hash::{KECCAK_RC, STATE_LANES};
use verifier::keccak::{
    BITS, INPUT_WORDS, KeccakShape, LOCAL_BITS, OUTPUT_WORDS, PACK, PACK_BITS, PRODUCT_BITS, RMFE_PROJECT, along,
    input_slice_weights, instance_weights, linear_transpose, output_weights,
};
use verifier::layout::{
    BUS_BITS, BYTECODE_FINAL_COUNTERS, BusBlock, Form, K_BITS, Layout, MEMORY_0, MEMORY_1, MEMORY_FINAL_COUNTERS,
    SEP_BYTECODE, SEP_MEM, SEP_STATE, Table, constant, gpow,
};
use verifier::layout::{GLOBAL_COLUMN_BASES, KECCAK_INW, KECCAK_OUT, N_TABLES, OP_KECCAK, build_layout};
use verifier::multilinear::{dot, eq_eval, eq_kernel, index_mle, log2_ceil, multilinear_eval, padding_weight};
use verifier::ring_switch::{RING_MAP_WIDTH, frobenius_8, ring_coefficients};
use verifier::{
    BATCH_GRINDING_BITS, Bytecode, Digest, E, K, KECCAK_INPUT_BASE, KECCAK_WORD_BITS, MAX_LOG_INV_RATE, MAX_STACKED_LOG, MIN_LOG_INV_RATE, MIN_STACKED_LOG,
    OOD_GRINDING_BITS, VerifierError, grinding_bits,
};

use crate::ops::Ops;

/// `[1, x, ..., x^(n-1)]`.
pub(crate) fn powers(x: E, n: usize) -> Vec<E> {
    let mut out = Vec::with_capacity(n);
    let mut p = E::ONE;
    for _ in 0..n {
        out.push(p);
        p *= x;
    }
    out
}

/// A sumcheck round's polynomial, its fixed coefficient derived from the claim, then the round's grind.
fn round_poly<O: Ops>(o: &mut O, count: usize, claim: O::V, eq: Option<E>) -> Result<Vec<O::V>, VerifierError> {
    let poly = match eq {
        // `q(0) + q(1) == claim`: the transcript holds c0, c2, c3, ...
        None => {
            let c0 = o.next_scalar()?;
            let tail = o.next_scalars(count - 2)?;
            let sum = o.sum(&tail);
            let c1 = o.add(claim, sum);
            [vec![c0, c1], tail].concat()
        }
        // `(1 + r) q(0) + r q(1) == claim`: the transcript holds c1, c2, ...
        Some(r) => {
            let tail = o.next_scalars(count - 1)?;
            let sum = o.sum(&tail);
            let rs = o.scale(sum, r);
            let c0 = o.add(claim, rs);
            [vec![c0], tail].concat()
        }
    };
    o.grind_check(grinding_bits((count - 1 + usize::from(eq.is_some())) as u128))?;
    Ok(poly)
}

/// A sumcheck: the point it ends on and the claim left there.
pub(crate) fn sumcheck<O: Ops>(
    o: &mut O,
    mut claim: O::V,
    count: usize,
    equalities: &[Option<E>],
) -> Result<(Vec<E>, O::V), VerifierError> {
    let mut point = Vec::with_capacity(equalities.len());
    for &eq in equalities {
        let poly = round_poly(o, count, claim, eq)?;
        let challenge = o.sample();
        point.push(challenge);
        claim = o.poly_eval(&poly, challenge);
    }
    Ok((point, claim))
}

/// A multilinear table of values at a public point.
fn mle<O: Ops>(o: &mut O, values: &[O::V], point: &[E]) -> Result<O::V, VerifierError> {
    if values.len() != 1 << point.len() {
        // The verifier's `multilinear_eval` refuses a table that is not a power of two the point's size.
        multilinear_eval(&vec![E::ZERO; values.len()], point)?;
    }
    let eq = eq_kernel(point);
    Ok(o.dot(&eq, values))
}

fn product<O: Ops>(o: &mut O, values: &[O::V]) -> O::V {
    let mut acc = o.constant(E::ONE);
    for &v in values {
        acc = o.mul(acc, v);
    }
    acc
}

/// A claim on a committed column, its value possibly hidden.
#[derive(Clone, Debug)]
pub struct ColumnClaim<V> {
    pub column: usize,
    pub point: Vec<E>,
    pub value: V,
}

/// The bus GKR (`bus.rs`'s `verify_gkr_grand_products`).
/// The GKR's count root, its point, and the trees' leaf values there.
type Gkr<V> = (V, Vec<E>, Vec<V>);

fn gkr<O: Ops>(o: &mut O, depth: usize) -> Result<Gkr<O::V>, VerifierError> {
    let (shared, count) = (o.next_scalar()?, o.next_scalar()?);
    let mut values = vec![shared, shared, count];
    let mut point: Vec<E> = Vec::new();
    let mut layer = depth;
    while layer > 0 {
        let step = if layer % 2 == 1 { 1 } else { 2 };
        o.grind_check(grinding_bits(N_TREES as u128 - 1))?;
        let combiner = o.sample();
        let claim = o.poly_eval(&values, combiner);
        let equalities: Vec<Option<E>> = point.iter().copied().map(Some).collect();
        let (x, claim) = sumcheck(o, claim, (1 << step) + 1, &equalities)?;
        let children = (0..N_TREES)
            .map(|_| o.next_scalars(1 << step))
            .collect::<Result<Vec<_>, _>>()?;
        let products: Vec<O::V> = children.iter().map(|child| product(o, child)).collect();
        let expected = o.poly_eval(&products, combiner);
        o.require_eq(claim, expected, VerifierError::GkrLayer(layer))?;
        let last = layer == step;
        o.grind_check(grinding_bits((step << usize::from(last)) as u128))?;
        let y = o.samples(step);
        values = children
            .iter()
            .map(|child| mle(o, child, &y))
            .collect::<Result<_, _>>()?;
        point = [y, x].concat();
        layer -= step;
    }
    Ok((count, point, values))
}

/// What the bus leaves (`bus.rs`'s `BusResult`).
pub struct Bus<V> {
    pub claims: Vec<ColumnClaim<V>>,
    pub bytecode_point: Vec<E>,
    pub bytecode_value: V,
    pub point: Vec<E>,
    pub forms: Vec<Vec<Form>>,
    pub totals: Vec<V>,
}

/// The bus (`bus.rs`'s `verify_bus_balance`).
pub fn bus<O: Ops>(o: &mut O, layout: &Layout) -> Result<Bus<O::V>, VerifierError> {
    let framework_log_rows = framework_log_rows(layout.log_memory, layout.log_bytecode);
    let push_layout = bus_layout(&framework_log_rows, &layout.push);
    let pull_layout = bus_layout(&framework_log_rows, &layout.pull);
    let count_layout = bus_layout(&[], &layout.count);
    if push_layout.depth >= 64 {
        return Err(VerifierError::AnnouncedTableSizes);
    }

    o.grind_check(bus_grinding_bits(push_layout.depth))?;
    let weights = o.samples(1 << BUS_BITS);
    let beta = o.sample();
    let (count_root, point, tree_values) = gkr(o, push_layout.depth)?;
    o.require_nonzero(count_root, VerifierError::BusCountZero)?;

    let memory_low = &point[..layout.log_memory];
    let bytecode_low = &point[..layout.log_bytecode];
    let memory = o.next_scalars(2)?;
    let memory_final = o.next_scalar()?;
    let bytecode_final = o.next_scalar()?;
    let claim = |column: usize, point: &[E], value| ColumnClaim {
        column,
        point: point.to_vec(),
        value,
    };
    let mut claims: Vec<ColumnClaim<O::V>> = [MEMORY_0, MEMORY_1]
        .map(|column| claim(column, memory_low, memory[column]))
        .into();
    claims.push(claim(MEMORY_FINAL_COUNTERS, memory_low, memory_final));
    claims.push(claim(BYTECODE_FINAL_COUNTERS, bytecode_low, bytecode_final));
    let memory_index = index_mle(memory_low);
    let bytecode_index = index_mle(bytecode_low);

    // The bytecode's share is a function of the public bytecode and the challenges: it travels in the clear.
    let hidden = o.is_hidden();
    o.set_hidden(false);
    let bytecode_share = o.next_scalar()?;
    let (slot_point, claim) = sumcheck(o, bytecode_share, 3, &[None; BUS_BITS])?;
    let bytecode_value = o.next_scalar()?;
    let bytecode_point = [bytecode_low, &slot_point].concat();
    let share_weight = dot(&eq_kernel(&slot_point), &weights);
    let expected = o.scale(bytecode_value, share_weight);
    o.require_eq(claim, expected, VerifierError::BytecodeShare)?;
    o.set_hidden(hidden);

    let framework = |o: &mut O, pc: O::V, memory_count: O::V, bytecode_count: O::V| {
        let c = |o: &mut O, e: E| o.constant(e);
        let state = [c(o, SEP_STATE), pc, c(o, gpow(0))];
        let mem = [c(o, SEP_MEM), c(o, memory_index), memory_count, memory[0], memory[1]];
        let code = [c(o, SEP_BYTECODE), c(o, bytecode_index), bytecode_count];
        let state = o.dot(&weights[..3], &state);
        let mem = o.dot(&weights[..5], &mem);
        let code = o.dot(&weights[..3], &code);
        let code = o.add(code, bytecode_share);
        vec![state, mem, code]
    };
    let one = o.constant(E::ONE);
    let push_pc = o.constant(gpow(0));
    let final_pc = o.constant(gpow((1 << layout.log_bytecode) - 1));
    let push_framework = framework(o, push_pc, one, one);
    let pull_framework = framework(o, final_pc, memory_final, bytecode_final);
    type Side<'a, V> = (&'a [BusBlock], &'a BusLayout, Vec<V>, &'a [E], E);
    let sides: [Side<O::V>; N_TREES] = [
        (&layout.push, &push_layout, push_framework, &weights, beta),
        (&layout.pull, &pull_layout, pull_framework, &weights, beta),
        (&layout.count, &count_layout, vec![], &[E::ONE], E::ZERO),
    ];

    let mut totals = Vec::new();
    let mut forms = vec![vec![Form::default(); N_TREES]; layout.tables.len()];
    for (side, (blocks, side_layout, framework_fingerprints, side_weights, side_beta)) in sides.into_iter().enumerate()
    {
        let framework_selectors: Vec<E> = side_layout.framework.iter().map(|p| p.eq_above(&point)).collect();
        let table_selectors: Vec<E> = side_layout.tables.iter().map(|p| p.eq_above(&point)).collect();
        let shifted: Vec<O::V> = framework_fingerprints
            .iter()
            .map(|&f| {
                let b = o.constant(side_beta);
                o.add(b, f)
            })
            .collect();
        let known = o.dot(&framework_selectors, &shifted);
        let mut padding_rows = E::ZERO;
        for (&selector, block) in table_selectors.iter().zip(blocks) {
            let form = &mut forms[block.owner][side];
            let mut block_form = constant(side_beta);
            for (slot, coordinate) in block.coordinates.iter().enumerate() {
                block_form.add_scaled(coordinate, side_weights[slot]);
            }
            form.add_scaled(&block_form, selector);
            let padding = &layout.tables[block.owner].padding;
            let weight = padding_weight(&point[..block.log_rows], block.rows);
            padding_rows += selector * weight * (block_form.evaluate(padding) + E::ONE);
        }
        let ones_padding = framework_selectors.into_iter().chain(table_selectors).sum::<E>() + E::ONE;
        let public = o.constant(ones_padding + padding_rows);
        let total = o.add(tree_values[side], known);
        totals.push(o.add(total, public));
    }

    Ok(Bus {
        claims,
        bytecode_point,
        bytecode_value,
        point,
        forms,
        totals,
    })
}

/// A polynomial of degree at most two in a table's columns, its coefficients public.
#[derive(Clone, Debug, Default)]
struct Quadratic {
    terms: Vec<(Vec<usize>, E)>,
}

/// A table's constraints as [`Quadratic`]s, read back from the function by interpolation: the constraints'
/// coefficients are constants of the protocol, so the monomials present never depend on a value.
///
/// # Panics
///
/// Panics if a constraint is not of degree at most two, which the check at a pseudo-random point catches.
/// A table's constraints as monomial lists, `[]` the constant, `[i]` and `[i, j]` its columns: what a guest's walk
/// writes out.
#[doc(hidden)]
pub fn constraint_terms(table: &Table) -> Vec<Vec<(Vec<usize>, E)>> {
    constraint_quadratics(table).into_iter().map(|q| q.terms).collect()
}

fn constraint_quadratics(table: &Table) -> Vec<Quadratic> {
    let width = table.width();
    let n = table.n_constraints();
    if n == 0 {
        return vec![];
    }
    let f = |x: &[E]| (table.constraints)(x);
    let zero = vec![E::ZERO; width];
    let unit = |i: usize, v: E| {
        let mut x = zero.clone();
        x[i] = v;
        x
    };
    let c = f(&zero);
    let g = E::GEN;
    let mut out: Vec<Quadratic> = (0..n)
        .map(|k| Quadratic {
            terms: if c[k] == E::ZERO { vec![] } else { vec![(vec![], c[k])] },
        })
        .collect();
    let at_one: Vec<Vec<E>> = (0..width).map(|i| f(&unit(i, E::ONE))).collect();
    for i in 0..width {
        let at_g = f(&unit(i, g));
        for k in 0..n {
            // f(t e_i) = c + a t + b t^2 at t = 1 and t = g.
            let (d1, d2) = (at_one[i][k] + c[k], at_g[k] + c[k]);
            let b = (d2 + d1 * g) * (g * g + g).inv();
            let a = d1 + b;
            if a != E::ZERO {
                out[k].terms.push((vec![i], a));
            }
            if b != E::ZERO {
                out[k].terms.push((vec![i, i], b));
            }
        }
    }
    for i in 0..width {
        for j in i + 1..width {
            let mut x = unit(i, E::ONE);
            x[j] = E::ONE;
            let both = f(&x);
            for k in 0..n {
                let cross = both[k] + at_one[i][k] + at_one[j][k] + c[k];
                if cross != E::ZERO {
                    out[k].terms.push((vec![i, j], cross));
                }
            }
        }
    }
    let probe: Vec<E> = (0..width as u64)
        .map(|i| E::new(0x9E37_79B9 * (i + 3), i * i + 7))
        .collect();
    let expected = f(&probe);
    for (q, &e) in out.iter().zip(&expected) {
        let v: E = q
            .terms
            .iter()
            .map(|(m, c)| m.iter().fold(*c, |acc, &i| acc * probe[i]))
            .sum();
        assert_eq!(v, e, "a table constraint of degree at most two");
    }
    out
}

/// Evaluate monomials of degree at most two over a table's columns, each product of two columns made once.
struct Monomials<'a, V> {
    columns: &'a [V],
    products: BTreeMap<(usize, usize), V>,
}

impl<'a, V: Copy> Monomials<'a, V> {
    fn new(columns: &'a [V]) -> Self {
        Self {
            columns,
            products: BTreeMap::new(),
        }
    }

    fn eval<'t, O: Ops<V = V>>(&mut self, o: &mut O, terms: impl Iterator<Item = (&'t [usize], E)>) -> V {
        let mut acc = o.zero();
        for (monomial, c) in terms {
            let term = match *monomial {
                [] => o.constant(c),
                [i] => o.scale(self.columns[i], c),
                [i, j] => {
                    let key = (i.min(j), i.max(j));
                    let p = match self.products.get(&key) {
                        Some(&p) => p,
                        None => {
                            let p = o.mul(self.columns[key.0], self.columns[key.1]);
                            self.products.insert(key, p);
                            p
                        }
                    };
                    o.scale(p, c)
                }
                _ => panic!("a monomial of degree at most two"),
            };
            acc = o.add(acc, term);
        }
        acc
    }
}

/// A table's point, and its columns' evaluations there.
pub type TableEvaluations<V> = (Vec<E>, Vec<V>);

/// The table sumcheck (`bus.rs`'s `table_sumcheck`).
pub fn table_sumcheck<O: Ops>(
    o: &mut O,
    tables: &[Table],
    table_log_heights: &[usize],
    bus_forms: &[Vec<Form>],
    constraint_powers: &[E],
    form_powers: &[E],
    equality_point: &[E],
    target: O::V,
) -> Result<Vec<TableEvaluations<O::V>>, VerifierError> {
    let n_rounds = table_log_heights.iter().copied().max().unwrap_or(0);
    let (challenges, claim) = sumcheck(o, target, 4, &vec![None; n_rounds])?;
    let point: Vec<E> = challenges.into_iter().rev().collect();
    let mut weights = vec![E::ONE; tables.len()];
    for (variable, &challenge) in point.iter().enumerate() {
        let equality = E::ONE + equality_point[variable] + challenge;
        for (index, &height) in table_log_heights.iter().enumerate() {
            weights[index] *= if height > variable { equality } else { challenge };
        }
    }

    let mut rows = Vec::with_capacity(tables.len());
    for (table, &height) in tables.iter().zip(table_log_heights) {
            rows.push((point[..height].to_vec(), o.next_scalars(table.width())?));
    }
    let mut terminal = o.zero();
    let mut cursor = 0;
    for (((table, (_, evaluations)), forms), &weight) in tables.iter().zip(&rows).zip(bus_forms).zip(&weights) {
        let mut monomials = Monomials::new(evaluations);
        let constraints: Vec<O::V> = constraint_quadratics(table)
            .iter()
            .map(|q| monomials.eval(o, q.terms.iter().map(|(m, c)| (m.as_slice(), *c))))
            .collect();
        let n_constraints = constraints.len();
        let summand = o.dot(&constraint_powers[cursor..cursor + n_constraints], &constraints);
        let form_values: Vec<O::V> = forms.iter().map(|form| monomials.eval(o, form.terms())).collect();
        let forms_sum = o.dot(form_powers, &form_values);
        let inner = o.add(summand, forms_sum);
        let weighted = o.scale(inner, weight);
        terminal = o.add(terminal, weighted);
        cursor += n_constraints;
    }
    o.require_eq(terminal, claim, VerifierError::TableSumcheckTerminal)?;
    Ok(rows)
}

/// A Keccak claim (`keccak.rs`'s `Claim`): only its value may be hidden.
struct Claim<V> {
    value: V,
    mu: Vec<E>,
    point: Vec<E>,
    weights: Vec<E>,
}

/// `keccak.rs`'s `verify_layer`.
fn keccak_layer<O: Ops>(
    o: &mut O,
    shape: KeccakShape,
    step: usize,
    claim: &Claim<O::V>,
) -> Result<Claim<O::V>, VerifierError> {
    let product_poly = o.next_scalars(PRODUCT_BITS)?;
    let functionals: Vec<E> = (0..PRODUCT_BITS)
        .map(|c| {
            (0..PACK)
                .filter(|&i| RMFE_PROJECT[i] >> c & 1 == 1)
                .map(|i| claim.mu[i])
                .sum::<E>()
        })
        .collect();
    let projected = o.dot(&functionals, &product_poly);
    let segments = eq_kernel(&claim.point[shape.pack_bits()..]);
    let mut iota = E::ZERO;
    for (segment, &weight) in segments.iter().enumerate().take(shape.segments()) {
        let constant = KECCAK_RC[shape.depth * (segment + 1) - step - 1];
        iota += weight
            * (0..64)
                .filter(|z| constant >> z & 1 == 1)
                .map(|z| claim.weights[z])
                .sum::<E>();
    }
    let iota_term = o.constant(iota * claim.mu.iter().copied().sum::<E>());
    let lhs = o.add(projected, iota_term);
    o.require_eq(lhs, claim.value, VerifierError::KeccakProduct)?;

    o.grind_check(grinding_bits(PRODUCT_BITS as u128 - 1))?;
    let s = o.sample();
    let mu = instance_weights(s);
    let kappa = mu.iter().copied().sum::<E>();
    let value = o.poly_eval(&product_poly, s);

    let equalities: Vec<_> = claim.point.iter().copied().map(Some).collect();
    let (point, value) = sumcheck(o, value, 3, &equalities)?;
    let (local, value) = sumcheck(o, value, 4, &[None; LOCAL_BITS])?;
    let t = o.next_scalars(3)?;
    let (eq_z, eq_lane) = (eq_kernel(&local[..6]), eq_kernel(&local[6..]));
    let at_local = claim
        .weights
        .chunks(64)
        .zip(&eq_lane)
        .map(|(lane, &e)| e * dot(&eq_z, lane))
        .sum::<E>();
    let kt0 = o.scale(t[0], kappa);
    let k = o.constant(kappa);
    let kt1 = o.add(k, t[1]);
    let prod = o.mul(kt1, t[2]);
    let inner = o.add(kt0, prod);
    let lhs = o.scale(inner, at_local);
    o.require_eq(lhs, value, VerifierError::KeccakLayer)?;

    o.grind_check(grinding_bits(2))?;
    let beta = o.sample();
    let lane_weights: [E; STATE_LANES] = std::array::from_fn(|lane| {
        let shifted = |k| eq_lane[along(64 * lane, k) / 64];
        eq_lane[lane] + beta * (shifted(4) + beta * shifted(3))
    });
    let weights: Vec<E> = (0..BITS).map(|j| lane_weights[j / 64] * eq_z[j % 64]).collect();
    let bt2 = o.scale(t[2], beta);
    let inner = o.add(t[1], bt2);
    let binner = o.scale(inner, beta);
    Ok(Claim {
        value: o.add(t[0], binner),
        mu,
        point,
        weights: linear_transpose(&weights),
    })
}

/// `keccak.rs`'s `slot_row`: the weight a claim puts on each slice at the slot point whose eq table is `slots`.
fn slot_row<V>(shape: KeccakShape, claim: &Claim<V>, first: usize, count: usize, slots: &[E]) -> [E; 64] {
    let segments = eq_kernel(&claim.point[shape.pack_bits()..]);
    let mut row = [E::ZERO; 64];
    for segment in 0..count {
        for (lane, weights) in claim.weights.chunks(64).enumerate() {
            let scale = segments[segment] * slots[STATE_LANES * (first + segment) + lane];
            for (out, &w) in row.iter_mut().zip(weights) {
                *out += scale * w;
            }
        }
    }
    row
}

/// A claim of the Keccak reduction's input: its weights, public, and its value.
pub type KeccakInput<V> = (Vec<E>, V);

/// `lib.rs`'s `keccak_claims`: the KECCAK table's claims on its output and input words, batched by an `eq` table over
/// [`KECCAK_WORD_BITS`] challenges, as one claim on the output's bits and one on the input words.
pub fn keccak_claims<O: Ops>(o: &mut O, out: &[O::V], input: &[O::V]) -> [KeccakInput<O::V>; 2] {
    let weights = eq_kernel(&o.samples(KECCAK_WORD_BITS));
    let (w_out, w_in) = (&weights[..OUTPUT_WORDS], &weights[KECCAK_INPUT_BASE..][..INPUT_WORDS]);
    let out_value = o.dot(w_out, out);
    let in_value = o.dot(w_in, input);
    [(output_weights(w_out), out_value), (w_in.to_vec(), in_value)]
}

/// `keccak.rs`'s `verify_keccak`: the opening's point and its 64 slices.
pub fn keccak<O: Ops>(
    o: &mut O,
    shape: KeccakShape,
    instance: &[E],
    (output, output_value): (&[E], O::V),
    (inputs, input_value): (&[E], O::V),
) -> Result<(Vec<E>, Vec<O::V>), VerifierError> {
    if !(instance.len() == shape.log_steps
        && output.len() == BITS
        && inputs.len() <= INPUT_WORDS
        && shape.log_steps >= PACK_BITS)
    {
        return Err(VerifierError::AnnouncedTableSizes);
    }
    let segment_bits = log2_ceil(shape.segments() as u64);
    o.grind_check(grinding_bits(segment_bits as u128))?;
    let segment = o.samples(segment_bits);
    let point = [&instance[PACK_BITS..], &segment[..]].concat();
    let committed = o.next_scalar()?;
    let last = o.scale(output_value, eq_kernel(&segment)[shape.segments() - 1]);
    let first = Claim {
        value: o.add(committed, last),
        mu: eq_kernel(&instance[..PACK_BITS]),
        point,
        weights: output.to_vec(),
    };
    let mut claim = keccak_layer(o, shape, 0, &first)?;
    for step in 1..shape.depth {
        claim = keccak_layer(o, shape, step, &claim)?;
    }

    o.grind_check(grinding_bits(2))?;
    let gamma = o.sample();
    let words = o.scale(input_value, gamma);
    let inner = o.add(committed, words);
    let batched = o.scale(inner, gamma);
    let value = o.add(claim.value, batched);
    let (at, value) = sumcheck(o, value, 3, &vec![None; shape.log_steps + shape.slot_bits()])?;
    let slices = o.next_scalars(K_BITS)?;
    let (step, slot) = at.split_at(shape.log_steps);
    let slots = eq_kernel(slot);
    let (low, pack) = step.split_at(PACK_BITS);
    let on_inputs = multilinear_eval(&claim.mu, low)? * eq_eval(&claim.point[..shape.pack_bits()], pack);
    let on_instance = eq_eval(instance, step);
    let inputs_row = slot_row(shape, &claim, 0, shape.segments(), &slots);
    let committed_row = slot_row(shape, &first, 1, shape.segments() - 1, &slots);
    let words_row = input_slice_weights(inputs, &slots);
    let weights: Vec<E> = (0..K_BITS)
        .map(|z| on_inputs * inputs_row[z] + on_instance * gamma * (committed_row[z] + gamma * words_row[z]))
        .collect();
    let lhs = o.dot(&weights, &slices);
    o.require_eq(lhs, value, VerifierError::KeccakOpening)?;
    Ok((at, slices))
}

/// `Psi(v) = sum_b g_b v^(2^b)` (`ring_switch.rs`'s `ring_psi`), without the last, unused square.
fn ring_psi<O: Ops>(o: &mut O, value: O::V, g: &[E]) -> O::V {
    let mut psi = o.zero();
    let mut power = value;
    for (b, &g_b) in g.iter().enumerate() {
        let term = o.scale(power, g_b);
        psi = o.add(psi, term);
        if b + 1 < g.len() {
            power = o.square(power);
        }
    }
    psi
}

/// `value^(2^(8 p))`, by squares.
fn frobenius<O: Ops>(o: &mut O, value: O::V, p: usize) -> O::V {
    (0..RING_MAP_WIDTH * p).fold(value, |v, _| o.square(v))
}

/// The ring switch (`ring_switch.rs`'s `ring_switch`): the target, possibly hidden, and the map's coefficients, from
/// which `verifier::ring_switch::ring_weight` gives the weight.
pub fn ring_switch<O: Ops>(o: &mut O, s: &[O::V]) -> Result<(O::V, Vec<E>), VerifierError> {
    o.grind_check(BATCH_GRINDING_BITS)?;
    let challenges = o.samples(2 * RING_MAP_WIDTH);
    let (f, g) = challenges.split_at(RING_MAP_WIDTH);
    let coefficients = ring_coefficients(f, g);
    let images: Vec<O::V> = s.iter().map(|&v| ring_psi(o, v, g)).collect();
    let mut target = o.zero();
    let mut z = E::GEN;
    for p in (0..RING_MAP_WIDTH).rev() {
        z = frobenius_8(z, 1);
        let at_z = o.poly_eval(&images, z);
        let lifted = frobenius(o, at_z, p);
        let term = o.scale(lifted, f[p]);
        target = o.add(target, term);
    }
    Ok((target, coefficients))
}

/// The announced sizes: the memory's log size, each table's row count, and the opening's log inverse rate, then the
/// layout they give (`lib.rs`'s `walk`, step 1).
pub fn announced<'b, O: Ops>(o: &mut O, bytecode: &'b Bytecode) -> Result<(Layout<'b>, usize), VerifierError> {
    let announced: Vec<E> = o
        .next_scalars(2 + N_TABLES)?
        .into_iter()
        .map(|v| public(o, v))
        .collect();
    if !announced.iter().all(|value| value.c1 == 0) {
        return Err(VerifierError::AnnouncedHighLimb);
    }
    let log_memory = announced[0].c0;
    let table_rows: Vec<u64> = announced[1..1 + N_TABLES].iter().map(|value| value.c0).collect();
    let log_inverse_rate = announced[1 + N_TABLES].c0;
    if !(MIN_LOG_INV_RATE as u64..=MAX_LOG_INV_RATE as u64).contains(&log_inverse_rate) {
        return Err(VerifierError::PcsInverseRate);
    }
    let layout = build_layout(bytecode, log_memory, &table_rows)?;
    if !(MIN_STACKED_LOG..=MAX_STACKED_LOG).contains(&layout.stack_log) {
        return Err(VerifierError::CommittedSize);
    }
    Ok((layout, log_inverse_rate as usize))
}

/// What the section from the bus through the Keccak reduction leaves: every column claim, the ring switch's input
/// (the reduction's point and its 64 slices), and the bytecode's claim.
pub struct Body<V> {
    pub claims: Vec<ColumnClaim<V>>,
    pub ring_point: Vec<E>,
    pub slices: Vec<V>,
    pub bytecode_point: Vec<E>,
    pub bytecode_value: V,
}

/// The walk from the bus through the Keccak reduction's slices (`lib.rs`'s `walk`, steps 3 to 6).
pub fn body<O: Ops>(o: &mut O, layout: &Layout, public_input: &[u8; 32]) -> Result<Body<O::V>, VerifierError> {
    let bus = bus(o, layout)?;

    let n_constraints: usize = layout.tables.iter().map(|table| table.n_constraints()).sum();
    let n_powers = n_constraints + N_TREES;
    o.grind_check(grinding_bits(n_powers as u128 - 1))?;
    let xi = o.sample();
    let xi_powers = powers(xi, n_powers);
    let (constraint_powers, form_powers) = xi_powers.split_at(n_constraints);
    let target = o.dot(form_powers, &bus.totals);
    let evaluations = table_sumcheck(
        o,
        &layout.tables,
        &layout.table_log_heights,
        &bus.forms,
        constraint_powers,
        form_powers,
        &bus.point,
        target,
    )?;
    let mut claims = bus.claims;
    for (base, (point, values)) in GLOBAL_COLUMN_BASES.into_iter().zip(&evaluations) {
        claims.extend(values.iter().enumerate().map(|(local, &value)| ColumnClaim {
            column: base + local,
            point: point.clone(),
            value,
        }));
    }

    let public_challenge = o.sample();
    let (first, second) = Digest(*public_input).halves();
    let memory_vars = layout.placements[MEMORY_0].expect("memory is committed").variables;
    let mut public_point = vec![E::ZERO; memory_vars];
    public_point[0] = public_challenge;
    for (column, (low, high)) in [MEMORY_0, MEMORY_1]
        .into_iter()
        .zip([(first.c0, second.c0), (first.c1, second.c1)])
    {
        let value = multilinear_eval(&[K(low), K(high)], &[public_challenge])?;
        claims.push(ColumnClaim {
            column,
            point: public_point.clone(),
            value: o.constant(value),
        });
    }

    let (point, values) = &evaluations[OP_KECCAK];
    let [output, inputs] = keccak_claims(
        o,
        &values[KECCAK_OUT..KECCAK_OUT + OUTPUT_WORDS],
        &values[KECCAK_INW..KECCAK_INW + INPUT_WORDS],
    );
    let (ring_point, slices) = keccak(o, layout.keccak, point, (&output.0, output.1), (&inputs.0, inputs.1))?;
    Ok(Body {
        claims,
        ring_point,
        slices,
        bytecode_point: bus.bytecode_point,
        bytecode_value: bus.bytecode_value,
    })
}

/// What the plain proof's walk leaves for its opening.
pub struct Inner<'b, V> {
    pub layout: Layout<'b>,
    pub log_inverse_rate: usize,
    pub root: Digest,
    /// The commitment's OOD sample: its point and value.
    pub ood: (Vec<E>, E),
    pub body: Body<V>,
}

fn public<O: Ops>(o: &O, v: O::V) -> E {
    o.public(v).expect("read outside the hidden section")
}

/// A plain execution proof's walk from the announced sizes through the Keccak reduction's slices. With `hidden`, the
/// section from the bus through the slices is read as hidden: a plain proof is a zero-knowledge one padded by zero.
pub fn inner<'b, O: Ops>(
    o: &mut O,
    bytecode: &'b Bytecode,
    public_input: &[u8; 32],
    hidden: bool,
) -> Result<Inner<'b, O::V>, VerifierError> {
    let (layout, log_inverse_rate) = announced(o, bytecode)?;
    let halves = o.next_scalars(2)?;
    let root = Digest::from_halves(public(o, halves[0]), public(o, halves[1]));
    o.grind_check(OOD_GRINDING_BITS)?;
    let ood_point = o.samples(layout.stack_log);
    let ood_value = o.next_scalar()?;
    let ood = (ood_point, public(o, ood_value));
    o.set_hidden(hidden);
    let body = body(o, &layout, public_input)?;
    o.set_hidden(false);
    Ok(Inner {
        layout,
        log_inverse_rate,
        root,
        ood,
        body,
    })
}
