//! The guest's outer proof (`guests/zk.py`) against the native one, on the toy inner verifier: the same claim value,
//! and the same image of the key claim's weight at a point.

mod guest;

use guest::{program, words};
use lean_vm_core::cpu::execute;
use rand::{Rng, SeedableRng, rngs::StdRng};
use verifier::{Digest, E, Transcript};
use zk::keys::KeyCommitment;
use zk::outer::{Beside, opening_claim_at, read_claims, toy};
use zk::record::Recorder;

/// The toy's walk in the guest: the key commitment's root and OOD, the toy's scalars and rows, then the outer proof to
/// `lambda`, and the claim. The key point is a hint; the claim's value and image are the public input.
const MAIN: &str = r#"    # Every buffer first: a function's buffers come before its first call.
    stream = HeapBuf(TOY_STREAM)
    ood_z = HeapBuf(const(ZK_SLOT_LOG + 3))
    aux = HeapBuf(3)
    tape = HeapBuf(const(5 * ZK_NODE_CELLS))
    rows = HeapBuf(const(6 * ZK_ROW_CELLS))
    pt = HeapBuf(TOY_LOG_ROWS)
    eqbuf = HeapBuf(const(2 ** (TOY_LOG_ROWS + 1)))
    kp = HeapBuf(const(ZK_SLOT_LOG + 1))
    img = HeapBuf(const(ZK_NODE0 + 5))
    tau = HeapBuf(TOY_LOG_ROWS)
    g_squares = exponent_tables()
    tabs = g_squares * GEN ** WIN_TAB_AT
    hint_witness(stream[0:TOY_STREAM], "stream")
    sp = StackBuf(KECCAK_STATE)
    keccak([0, 0], [0, 0], sp, tail=[DS_SEED, 0, 0, 0], len=68)
    cursor = stream
    # The key commitment: its root, then the OOD sample after its grind.
    rate = StackBuf(8)
    root0, cursor = fs_next(rate, 0, cursor)
    root1, cursor = fs_next(rate, 1, cursor)
    sp, z0, cursor = fs_grind_squeeze(sp, rate, 2, cursor, tabs, OOD_GRIND_BITS)
    f0, f1, f2, f3, f4 = squeeze_point_from(sp[0], sp[1], sp[2], sp[3], sp[4], z0, ood_z, ZK_SLOT_LOG + 3)
    rate = StackBuf(8)
    ood_v, cursor = fs_next(rate, 0, cursor)
    # The toy: x, y, z hidden, w clear, a challenge c, then the hidden line.
    x, cursor = fs_next(rate, 1, cursor)
    y, cursor = fs_next(rate, 2, cursor)
    z, cursor = fs_next(rate, 3, cursor)
    cap = fs_cap(f0, f1, f2, f3, f4)
    sp = fs_perm(cap, rate, 4)
    rate = StackBuf(8)
    w, cursor = fs_next(rate, 0, cursor)
    sp, c = squeeze(sp, rate, 1)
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
    f0, f1, f2, f3, f4, cursor, rows_value, gamma, mask = zk_spartan(sp, rate, 4, cursor, tabs, tau, pt, TOY_LOG_ROWS)
    cap = fs_cap(f0, f1, f2, f3, f4)
    no_rate = StackBuf(8)
    sp, lam = squeeze(cap, no_rate, 0)
    eqtree(pt, eqbuf, TOY_LOG_ROWS)
    eqr = eqbuf * GEN ** (2 ** TOY_LOG_ROWS - 2)
    value = rows_value + zk_rows_constant(rows, eqr, gamma, nr) + lam * mask
    # The key point's images, then the claim's.
    hint_witness(kp[0:ZK_SLOT_LOG + 1], "kp")
    zk_slot_images(img, kp, GEN)
    zk_aux_images(img, GEN ** 4, GEN ** 3)
    zk_forward(img, tape, nn)
    rows_image = zk_rows_image(rows, img, eqr, gamma, nr)
    image = zk_outer_image(img, eqr, gamma, lam, pt, rows_image, nr, TOY_LOG_ROWS)
    public = GEN ** 0
    public[1] = value
    public[GEN] = image
    return
"#;

/// The native side: the toy's record, the outer claims, and the expected value and image at `point`.
fn native(proof: &[u8], point: &[E]) -> (Vec<E>, Vec<E>, E, E, usize) {
    let mut t = Transcript::new(proof, Digest([0; 32]), Digest([0; 32]), true);
    let keys = KeyCommitment::read(&mut t, toy::SHAPE).unwrap();
    let mut o = Recorder::new(t);
    toy::toy(&mut o).unwrap();
    let (record, mut t) = o.finish();
    let (claims, sent, lambda) = read_claims(&mut t, &record).unwrap();
    let (value, image) = opening_claim_at(&record, &claims, &sent, lambda, point, Beside::ALONE);
    keys.verify_at(
        &mut t,
        &|x| opening_claim_at(&record, &claims, &sent, lambda, x, Beside::ALONE).1,
        value,
    )
    .unwrap();
    let read = t.finish().unwrap();
    (read.scalars, sent, value, image, claims.rows.point.len())
}

#[test]
fn the_guest_outer_proof_is_the_native_one() {
    let proof = toy::prove_toy(false, 11);
    let mut rng = StdRng::seed_from_u64(3);
    let point: Vec<E> = (0..toy::SHAPE.data_log)
        .map(|_| E::new(rng.random(), rng.random()))
        .collect();
    let (scalars, sent, value, image, log_rows) = native(&proof, &point);
    let guest = program(
        MAIN,
        &[
            ("TOY_STREAM", scalars.len().to_string()),
            ("TOY_LOG_ROWS", log_rows.to_string()),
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
}
