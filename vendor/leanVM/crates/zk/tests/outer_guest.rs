//! The guest's outer proof (`guests/zk.py`) against the native one, on the toy inner verifier: the same claim value,
//! and the same image of the slot claim's weight at a point.
//!
//! The toy's keys are committed by the test-only stand-in (`zk::outer::clear`), whose slots the guest absorbs as the
//! stream's first words; the key opening itself is the seam, not walked here.
//!
//! Then `zk_outer_dispatch`, the guest's outer proof at a record's runtime sizes up to its claims and lambda, against
//! `outer::read_claims` on real records: the toy's and the fixture's hidden walk's, under random keys.

#[path = "../../stable_prover/lean_vm_core/tests/verifiers/fixture.rs"]
#[allow(dead_code)]
mod fixture;
mod guest;

use guest::{program, words};
use lean_vm_core::cpu::execute;
use rand::{Rng, SeedableRng, rngs::StdRng};
use verifier::{Digest, E, Transcript};
use zk::outer::clear::ClearOpening;
use zk::outer::toy::{self, N_SLOTS};
use zk::outer::{SlotClaim, read_claims, slot_images};
use zk::record::Recorder;

/// The toy's walk in the guest: the stand-in's slots, the toy's scalars and rows, then the outer proof to `lambda`,
/// and the claim. The slot point is a hint; the claim's value and image are the public input.
const MAIN: &str = r#"    # Every buffer first: a function's buffers come before its first call.
    stream = HeapBuf(TOY_STREAM)
    aux = HeapBuf(3)
    tape = HeapBuf(const(5 * ZK_NODE_CELLS))
    rows = HeapBuf(const(6 * ZK_ROW_CELLS))
    pt = HeapBuf(TOY_LOG_ROWS)
    eqbuf = HeapBuf(const(2 ** (TOY_LOG_ROWS + 1)))
    kp = HeapBuf(ZK_SLOT_LOG)
    img = HeapBuf(const(ZK_NODE0 + 5))
    tau = HeapBuf(TOY_LOG_ROWS)
    hint_witness(stream[0:TOY_STREAM], "stream")
    sp = StackBuf(KECCAK_STATE)
    keccak([0, 0], [0, 0], sp[0:2], tail=[DS_SEED, 0, 0, 0], len=68)
    cursor = stream
    # The stand-in's slots, in the clear: four a step.
    for b in unroll(0, TOY_SLOTS // 4):
        rate = StackBuf(8)
        for i in unroll(0, 4):
            v, cursor = fs_next(rate, i, cursor)
        sp = fs_perm(sp, rate, 4)
    # The toy: x, y, z hidden, w clear, a challenge c, then the hidden line.
    rate = StackBuf(8)
    x, cursor = fs_next(rate, 0, cursor)
    y, cursor = fs_next(rate, 1, cursor)
    z, cursor = fs_next(rate, 2, cursor)
    w, cursor = fs_next(rate, 3, cursor)
    sp, c = squeeze(sp, rate, 4)
    rate = StackBuf(8)
    line, cursor = fs_next(rate, 0, cursor)
    # Its record. The auxiliary values are hinted now and bound when the outer proof sends them.
    hint_witness(aux[0:3], "aux")
    zero = GEN ** ZK_ZERO
    kx = GEN ** ZK_KEY_SLOT
    ky = kx * GEN
    kz = ky * GEN
    kl = kz * GEN
    a0 = GEN ** ZK_AUX0
    a1 = a0 * GEN
    a2 = a1 * GEN
    nn = GEN ** 0
    nr = GEN ** 0
    # x y = a0, then a0 + z = 0
    nr = zk_row(rows, nr, x, kx, y, ky, aux[GEN ** 0], a0)
    d, nn = zk_node(tape, nn, 1, a0, 1, kz)
    nr = zk_row(rows, nr, aux[GEN ** 0] + z, d, 1, zero, 0, zero)
    # x + w + 5 = 0: a constant moves no image
    nr = zk_row(rows, nr, x + w + 5, kx, 1, zero, 0, zero)
    # x a1 = 1
    nr = zk_row(rows, nr, x, kx, aux[GEN], a1, 1, zero)
    # z z = a2
    nr = zk_row(rows, nr, z, kz, z, kz, aux[GEN ** 2], a2)
    # x + c (y + a2) + line = 0
    yz, nn = zk_node(tape, nn, 1, ky, 1, a2)
    sc, nn = zk_node(tape, nn, c, yz, 0, zero)
    ex, nn = zk_node(tape, nn, 1, kx, 1, sc)
    dd, nn = zk_node(tape, nn, 1, ex, 1, kl)
    nr = zk_row(rows, nr, x + c * (y + aux[GEN ** 2]) + line, dd, 1, zero, 0, zero)
    # The outer proof: the auxiliary values, sent hidden, then the Spartan and lambda.
    s0, cursor = fs_next(rate, 1, cursor)
    s1, cursor = fs_next(rate, 2, cursor)
    s2, cursor = fs_next(rate, 3, cursor)
    assert s0 == aux[GEN ** 0]
    assert s1 == aux[GEN ** 1]
    assert s2 == aux[GEN ** 2]
    sq, cursor, rows_value, gamma, mask = zk_spartan(sp, rate, 4, cursor, tau, pt, TOY_LOG_ROWS)
    no_rate = StackBuf(8)
    sq, lam = squeeze(sq, no_rate, 0)
    eqtree(pt, eqbuf, TOY_LOG_ROWS)
    eqr = eqbuf * GEN ** (2 ** TOY_LOG_ROWS - 2)
    value = rows_value + zk_rows_constant(rows, eqr, gamma, nr) + lam * mask
    # The slot point's images, then the claim's.
    hint_witness(kp[0:ZK_SLOT_LOG], "kp")
    zk_slot_images(img, kp)
    zk_aux_images(img, GEN ** 4, GEN ** 3)
    zk_forward(img, tape, nn)
    rows_image = zk_rows_image(rows, img, eqr, gamma, nr)
    image = zk_outer_image(img, eqr, gamma, lam, pt, rows_image, nr, TOY_LOG_ROWS)
    public = GEN ** 0
    public[1] = value
    public[GEN] = image
    return
"#;

/// The native side: the proof's scalars, the auxiliary values sent, the claim's value and image at `point`, and the
/// outer system's row log.
fn native(proof: &[u8], point: &[E]) -> (Vec<E>, Vec<E>, E, E, usize) {
    toy::verify_toy(proof).expect("an honest toy proof");
    let mut t = Transcript::new(proof, Digest([0; 32]), Digest([0; 32]), true);
    let _ = ClearOpening::read(&mut t, N_SLOTS).unwrap();
    let mut o = Recorder::new(t);
    toy::toy(&mut o).unwrap();
    let (record, mut t) = o.finish();
    let (claims, sent, lambda) = read_claims(&mut t, &record).unwrap();
    let log_rows = claims.rows.point.len();
    let images = slot_images(point, N_SLOTS);
    let claim = SlotClaim {
        record: &record,
        claims,
        sent: sent.clone(),
        lambda,
        linear: Vec::new(),
    };
    let (value, image) = claim.image(|s| images[s]);
    let read = t.finish().unwrap();
    (read.scalars, sent, value, image, log_rows)
}

#[test]
fn the_guest_outer_proof_is_the_native_one() {
    let proof = toy::prove_toy(false, 11);
    let slot_log = N_SLOTS.trailing_zeros() as usize;
    let mut rng = StdRng::seed_from_u64(3);
    let point: Vec<E> = (0..slot_log)
        .map(|_| E::new(rng.random(), rng.random(), rng.random()))
        .collect();
    let (scalars, sent, value, image, log_rows) = native(&proof, &point);
    let guest = program(
        MAIN,
        slot_log,
        8,
        18,
        &[
            ("TOY_STREAM", scalars.len().to_string()),
            ("TOY_LOG_ROWS", log_rows.to_string()),
            ("TOY_SLOTS", N_SLOTS.to_string()),
        ],
    );
    let hints = vec![
        ("stream".to_string(), vec![words(&scalars)]),
        ("aux".to_string(), vec![words(&sent)]),
        ("kp".to_string(), vec![words(&point)]),
    ];
    let public = [zk::to_f(value), zk::to_f(image)];
    let execution = execute(&guest, &hints, public).unwrap();
    assert!(execution.unconstrained_reads.is_empty());
    // A wrong claim is refused.
    assert!(execute(&guest, &hints, [zk::to_f(value + E::ONE), zk::to_f(image)]).is_err());
    assert!(execute(&guest, &hints, [zk::to_f(value), zk::to_f(image + E::ONE)]).is_err());
    // So is a changed hidden scalar, or an auxiliary hint other than the value sent.
    let mut bad = scalars.clone();
    bad[N_SLOTS + 1] += E::ONE;
    let bad_stream = vec![("stream".to_string(), vec![words(&bad)]), hints[1].clone(), hints[2].clone()];
    assert!(execute(&guest, &bad_stream, public).is_err());
    let mut bad_aux = sent.clone();
    bad_aux[2] += E::ONE;
    let bad_hint = vec![hints[0].clone(), ("aux".to_string(), vec![words(&bad_aux)]), hints[2].clone()];
    assert!(execute(&guest, &bad_hint, public).is_err());
}

/// The outer proof of `record` at random keys, after its hidden scalars: what `zk_outer_dispatch` reads. The
/// transcript is a fresh one: `clear` random scalars, then the hidden section, the record's keys' count of random
/// scalars, so that the outer proof starts where a walk's would, the last `(clear + n_keys - 1) % 4 + 1` waiting.
fn outer_proof(record: &zk::record::Record, seed: u64, clear: usize) -> Vec<u8> {
    use primitives::transcript::ProverState;
    let mut rng = StdRng::seed_from_u64(seed);
    let n_slots = (zk::outer::KEY_SLOT + record.n_keys() + record.n_aux()).next_power_of_two();
    let slots = zk::outer::draw_slots(n_slots, &mut rng);
    let mut ps = ProverState::new([0; 4], [0; 4]);
    ps.set_keys(zk::outer::pad(&slots));
    for _ in 0..clear {
        ps.add_scalar(primitives::field::F192::new(rng.random(), rng.random(), rng.random()));
    }
    ps.set_hidden(true);
    for _ in 0..record.n_keys() {
        ps.add_scalar(primitives::field::F192::new(rng.random(), rng.random(), rng.random()));
    }
    ps.set_hidden(false);
    zk::outer::prove_claims(&mut ps, &slots, record);
    ps.into_proof()
}

/// The hidden section's words in full steps of four, then the last `ZT_K0` waiting, then `zk_outer_dispatch`, its
/// results against the native's.
const DISPATCH_MAIN: &str = r#"    stream = HeapBuf(ZT_STREAM)
    auxc = HeapBuf(ZK_AUX_CAP)
    expect = HeapBuf(const(4 + ZT_LR))
    recs = HeapBuf(const(6 * (ZT_QB + 1)))
    pend = HeapBuf(8)
    g_squares = exponent_tables()
    hint_witness(stream[0:ZT_STREAM], "stream")
    hint_witness(auxc[0:ZK_AUX_CAP], "aux")
    hint_witness(expect[0:4 + ZT_LR], "expect")
    sp = StackBuf(KECCAK_STATE)
    keccak([0, 0], [0, 0], sp[0:2], tail=[DS_SEED, 0, 0, 0], len=68)
    recs[GEN ** 0] = fs_ptr(sp)
    recs[GEN ** 5] = stream
    for xb in mul_range(1, GEN ** ZT_QB):
        rin = recs * xb ** 6
        bsp = rin[GEN ** 0]
        brate = StackBuf(8)
        b_cur = rin[GEN ** 5]
        for j in unroll(0, 4):
            v, b_cur = fs_next(brate, j, b_cur)
        bsp = fs_perm(bsp, brate, 4)
        rout = rin * GEN ** 6
        rout[GEN ** 0] = fs_ptr(bsp)
        rout[GEN ** 5] = b_cur
    rl = recs * GEN ** (6 * ZT_QB)
    cursor = rl[GEN ** 5]
    rate = StackBuf(8)
    for j in unroll(0, ZT_K0):
        v, cursor = fs_next(rate, j, cursor)
    for i in unroll(0, 2 * ZT_K0):
        pend[GEN ** i] = rate[i]
    f0, cursor, rows_value, gamma, mask, lam, opt, lr_g = zk_outer_dispatch(rl[GEN ** 0], pend, cursor, auxc, GEN ** ZT_N_AUX, GEN ** ZT_N_ROWS, g_squares, ZT_K0)
    assert lr_g == GEN ** ZT_LR
    assert cursor == stream * GEN ** ZT_STREAM
    assert rows_value == expect[GEN ** 0]
    assert gamma == expect[GEN ** 1]
    assert mask == expect[GEN ** 2]
    assert lam == expect[GEN ** 3]
    for i in unroll(0, ZT_LR):
        assert opt[GEN ** i] == expect[GEN ** (4 + i)]
    return
"#;

/// What a perturbation of the dispatch's run changes.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// A stream word, counted back from the end: the last three are `(a, b, c)`.
    Back(usize),
    /// An auxiliary value's hint.
    Aux(usize),
}

/// Runs `zk_outer_dispatch` on `record`'s outer proof after `clear` clear scalars, with `change` made; whether the
/// guest accepts.
fn dispatch(record: &zk::record::Record, clear: usize, change: Option<Change>) -> bool {
    let proof = outer_proof(record, 0xD15, clear);
    let mut t = Transcript::new(&proof, Digest([0; 32]), Digest([0; 32]), true);
    t.next_scalars(clear).unwrap();
    t.set_hidden(true);
    t.next_scalars(record.n_keys()).unwrap();
    let (claims, sent, lambda) = read_claims(&mut t, record).unwrap();
    let mut stream = t.finish().unwrap().scalars;
    let lr = claims.rows.point.len();
    let mut expect = vec![claims.rows.value, claims.rows.gamma, claims.mask.value, lambda];
    expect.extend(&claims.rows.point);
    let mut aux = sent.clone();
    aux.resize(AUX_CAP, E::ZERO);
    match change {
        Some(Change::Back(k)) => {
            let at = stream.len() - 1 - k;
            stream[at] += E::ONE;
        }
        Some(Change::Aux(j)) => aux[j] += E::ONE,
        None => {}
    }
    let prefix = clear + record.n_keys();
    let guest = program(
        DISPATCH_MAIN,
        6,
        AUX_CAP,
        18,
        &[
            ("ZT_STREAM", stream.len().to_string()),
            ("ZT_LR", lr.to_string()),
            ("ZT_QB", ((prefix - 1) / 4).to_string()),
            ("ZT_K0", ((prefix - 1) % 4 + 1).to_string()),
            ("ZT_N_AUX", record.n_aux().to_string()),
            ("ZT_N_ROWS", record.n_rows().to_string()),
        ],
    );
    let hints = vec![
        ("stream".to_string(), vec![words(&stream)]),
        ("aux".to_string(), vec![words(&aux)]),
        ("expect".to_string(), vec![words(&expect)]),
    ];
    let execution = execute(&guest, &hints, [primitives::field::F192::ZERO; 2]);
    if change.is_none() {
        assert!(execution.is_ok(), "{:?}", execution.err());
    }
    execution.is_ok()
}

/// The most auxiliary values a dispatch test's tape holds.
const AUX_CAP: usize = 1 << 12;

/// The toy's record.
fn toy_record() -> zk::record::Record {
    let proof = toy::prove_toy(false, 11);
    let mut t = Transcript::new(&proof, Digest([0; 32]), Digest([0; 32]), true);
    let _ = ClearOpening::read(&mut t, N_SLOTS).unwrap();
    let mut o = Recorder::new(t);
    toy::toy(&mut o).unwrap();
    o.finish().0
}

/// The fixture's hidden walk's record, read off its plain proof as hidden.
fn fixture_record() -> zk::record::Record {
    let f = fixture::fixture();
    let bytecode = f.program.bytecode();
    let t = Transcript::new(&f.proof, Digest(bytecode.fiat_shamir_iv()), Digest(f.public_input_bytes), true);
    let read = |t: &mut Transcript, layout: &verifier::layout::Layout, _: usize| {
        t.next_digest()?;
        t.samples(layout.stack_log);
        t.next_scalar().map(drop)
    };
    let hidden = zk::execution::record_transcript(t, bytecode, &f.public_input_bytes, read).unwrap();
    zk::execution::close(hidden.recorder).0
}

#[test]
fn the_guest_outer_dispatch_is_the_native_one_on_the_toy() {
    let record = toy_record();
    // Four keys then three auxiliary values: the first step full of keys (q = 1, r = 3); after one clear scalar more,
    // one key waits and the auxiliary values end its step (q = 0, r = 4).
    for clear in [0, 1] {
        assert!(dispatch(&record, clear, None));
        // A round's scalar, (a, b, c) each, and an auxiliary hint.
        for change in [Change::Back(4), Change::Back(0), Change::Back(1), Change::Back(2), Change::Aux(0), Change::Aux(2)] {
            assert!(!dispatch(&record, clear, Some(change)), "{change:?} accepted after {clear} clear");
        }
    }
}

#[test]
fn the_guest_outer_dispatch_is_the_native_one_on_the_fixtures_walk() {
    let record = fixture_record();
    assert!(dispatch(&record, 0, None));
    let last = record.n_aux() - 1;
    for change in [
        Change::Back(3),
        Change::Back(10),
        Change::Back(0),
        Change::Back(1),
        Change::Back(2),
        Change::Aux(0),
        Change::Aux(last / 2),
        Change::Aux(last),
    ] {
        assert!(!dispatch(&record, 0, Some(change)), "{change:?} accepted");
    }
}
