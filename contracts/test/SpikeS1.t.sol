// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../src/generated/Tables.sol";
import "../src/verifier/Errors.sol";
import { State, Ph, Hd, Lay } from "../src/verifier/S.sol";
import { IStage, Init, SliceNotConsumed } from "../src/verifier/Stage.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd, WrongBytecode } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier } from "../src/verifier/Verifier.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  Spike S1 (docs/spikes/S1-solidity-verdicts.md): a verdict by error selector,
  a cut-independent byte fingerprint, and the gas of the heaviest units. A
  prototype only: nothing in `src` changes.
*/

/// What a judge makes of a failed stage call.
enum Verdict { ACCEPT_SO_FAR, REJECTED, RETRY }

/**
  The judge: runs a stage call and sorts its failure. Only an allowlisted
  selector is a verdict; empty data (out of gas), a panic and every other
  selector revert so the call can be retried.
*/
contract Judge {

  function classify (
    bytes memory _reason
  ) public pure returns (Verdict) {
    if (_reason.length < 4) {
      return Verdict.RETRY;
    }
    bytes4 s = bytes4(_reason);
    if (
      s == GkrLayer.selector || s == BusCountZero.selector
      || s == BytecodeShare.selector || s == BytecodeValue.selector
      || s == TableSumcheckTerminal.selector
      || s == AnnouncedTableSizes.selector || s == AnnouncedHighLimb.selector
      || s == PcsInverseRate.selector || s == CommittedSize.selector
      || s == WhirShape.selector || s == QueryCountLadder.selector
      || s == GrindingNonce.selector || s == MerkleRootMismatch.selector
      || s == WhirFinalQuery.selector || s == WhirTerminal.selector
      || s == KeccakProduct.selector || s == KeccakLayer.selector
      || s == KeccakOpening.selector || s == StackedClaims.selector
      || s == ProgramRoot.selector || s == ProgramClaim.selector
      || s == ProofNotConsumed.selector
    ) {
      return Verdict.REJECTED;
    }

    /*
      `ProofExhausted` is content only once the slices reach the proof's
      meeting point; with today's stages a short slice raises it too, so the
      prototype treats it as a retry unless the caller handed the stage all of
      the unread proof (`judgeWhole`).
    */
    return Verdict.RETRY;
  }

  /**
    One stage call with a gas allowance; the verdict and the revert data.
  */
  function judge (
    IStage _stage,
    bytes calldata _state,
    bytes calldata _front,
    bytes calldata _back,
    uint256 _units,
    uint256 _gas
  ) external view returns (Verdict, bytes memory) {
    try _stage.run{ gas: _gas }(_state, _front, _back, "", _units) returns (
      bytes memory _next
    ) {
      return (Verdict.ACCEPT_SO_FAR, _next);
    } catch (bytes memory _reason) {
      return (classify(_reason), _reason);
    }
  }
}

/**
  The fingerprint of an upload, cut-independent: the length `N` and a chain over
  the keccaks of fixed blocks of `B` bytes, the last block short. Uploads come
  in chunks of whole blocks but the last; an `advance` hands the list of every
  block's hash, which the chain authenticates, and whole-block windows of the
  proof, each block checked against the list before any unit reads it.
*/
library Fp {

  uint256 internal constant B = 2048;

  /// A window's block is not the upload's: the caller sent wrong bytes.
  error WindowNotUploaded ();

  /// The block list sent is not the upload's.
  error BlockListMismatch ();

  /// The chain over block hashes, one step per hash.
  function chain (
    bytes32[] memory _hashes
  ) internal pure returns (bytes32 c) {
    for (uint256 i = 0; i < _hashes.length; ++i) {
      c = keccak256(abi.encode(c, _hashes[i]));
    }
  }

  /**
    What the hub computes as chunks arrive: each chunk whole blocks but the
    last. Returns the running chain and length.
  */
  function absorbChunk (
    bytes32 _c,
    uint256 _n,
    bytes memory _chunk
  ) internal pure returns (bytes32, uint256) {
    for (uint256 at = 0; at < _chunk.length; at += B) {
      uint256 len = _chunk.length - at < B ? _chunk.length - at : B;
      bytes32 h;
      assembly ("memory-safe") {
        h := keccak256(add(add(_chunk, 32), at), len)
      }
      _c = keccak256(abi.encode(_c, h));
    }
    return (_c, _n + _chunk.length);
  }

  /**
    A window of whole blocks from block `first`, checked against the list that
    the upload's chain authenticates. The proof's last block may be short.
  */
  function authenticate (
    bytes32 _root,
    uint256 _n,
    bytes32[] calldata _hashes,
    bytes calldata _window,
    uint256 _first
  ) internal pure {
    if (
      _hashes.length != (_n + B - 1) / B || chain(_hashes) != _root
    ) {
      revert BlockListMismatch();
    }
    uint256 at;
    uint256 k = _first;
    while (at < _window.length) {
      uint256 len = k * B + B <= _n ? B : _n - k * B;
      if (at + len > _window.length) {
        revert WindowNotUploaded();
      }
      if (keccak256(_window[at:at + len]) != _hashes[k]) {
        revert WindowNotUploaded();
      }
      at += len;
      ++k;
    }
  }
}

contract SpikeS1Test is
  Test {

  string constant PHASE0 = "../artifacts/phase0/";
  string constant PHASE1 = "../artifacts/phase1/";
  string constant TREE_DIR = "../artifacts/tree/";
  uint256 constant TX_GAS_CAP = 16_777_216;

  Verifier verifier;
  Judge judgeC;

  struct Fx {
    bytes32 iv;
    bytes32 publicInput;
    uint256 logBytecode;
    bytes32 root;
    uint256 programRate;
    uint256[] claim;
  }

  /// Per phase: the costliest unit, and the most bytes one unit reads.
  struct Profile {
    uint256[29] gas;
    uint256[29] front;
    uint256[29] back;
    uint256[29] count;
    uint256 stateBytes;
    uint256 meet;
  }

  function setUp () public {
    verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );
    judgeC = new Judge();
  }

  function phaseOf (
    bytes memory _state
  ) internal pure returns (uint256 p) {
    assembly ("memory-safe") {
      p := mload(add(_state, 64))
    }
  }

  function loadPlain (
    string memory _name
  ) internal view returns (Fx memory f, string memory json, bytes memory proof) {
    json = vm.readFile(string.concat(PHASE1, _name, ".json"));
    f.iv = vm.parseJsonBytes32(json, ".iv");
    f.publicInput = vm.parseJsonBytes32(json, ".public_input");
    f.logBytecode = vm.parseJsonUint(json, ".log_bytecode");
    proof = vm.readFileBinary(string.concat(PHASE0, _name, ".proof"));
  }

  function loadSettle (
    string memory _name
  ) internal view returns (Fx memory f, bytes memory proof) {
    string memory json = vm.readFile(string.concat(TREE_DIR, _name, ".json"));
    f.iv = vm.parseJsonBytes32(json, ".iv");
    f.publicInput = vm.parseJsonBytes32(json, ".public_input");
    f.logBytecode = vm.parseJsonUint(json, ".log_bytecode");
    f.root = vm.parseJsonBytes32(json, ".root");
    f.programRate = vm.parseJsonUint(json, ".program_log_inv_rate");
    f.claim = vm.parseJsonUintArray(json, ".claim");
    proof = vm.readFileBinary(string.concat(TREE_DIR, _name, ".proof"));
  }

  function initial (
    Fx memory f
  ) internal pure returns (bytes memory) {
    return f.root == 0 ? Init.state(f.iv, f.logBytecode, f.publicInput) :
      Init.committed(
        f.iv, f.logBytecode, f.root, f.programRate, f.publicInput, f.claim
      );
  }

  /**
    Units one at a time on the whole unread proof, profiled, until phase
    `stop`. Returns the state and the cursors.
  */
  function walk (
    bytes calldata _proof,
    bytes memory _state,
    uint256 _stop
  ) external view returns (bytes memory, uint256, uint256, Profile memory p) {
    uint256 fpos;
    uint256 bpos = _proof.length;
    while (phaseOf(_state) != _stop) {
      uint256 ph = phaseOf(_state);
      (bytes memory nxt, uint256 fr, uint256 br, uint256 g) =
        this.unitStep(_state, _proof[fpos:bpos]);
      if (g > p.gas[ph]) p.gas[ph] = g;
      if (fr > p.front[ph]) p.front[ph] = fr;
      if (br > p.back[ph]) p.back[ph] = br;
      ++p.count[ph];
      if (nxt.length > p.stateBytes) p.stateBytes = nxt.length;
      fpos += fr;
      bpos -= br;
      _state = nxt;
    }
    p.meet = fpos;
    return (_state, fpos, bpos, p);
  }

  /// One unit on the unread proof, measured in a fresh frame.
  function unitStep (
    bytes calldata _state,
    bytes calldata _unread
  ) external view returns (bytes memory nxt, uint256 fr, uint256 br, uint256 g) {
    IStage st = verifier.stageOf(phaseOf(_state));
    g = gasleft();
    (nxt, fr, br) = st.trial(_state, _unread, _unread, "", 1);
    g -= gasleft();
  }

  function show (
    string memory _name,
    Profile memory p,
    uint256 _len
  ) internal pure {
    console.log("%s: proof %d bytes, cursors meet at %d", _name, _len, p.meet);
    console.log("  largest state %d bytes", p.stateBytes);
    for (uint256 ph = 0; ph < 29; ++ph) {
      if (p.count[ph] == 0) continue;
      console.log(
        string.concat(
          "  phase ", vm.toString(ph), ": ", vm.toString(p.count[ph]),
          " units, max ", vm.toString(p.gas[ph]), " gas, max front ",
          vm.toString(p.front[ph]), " B, max back ", vm.toString(p.back[ph]),
          " B"
        )
      );
    }
  }

  /// The per-phase profile of the honest proofs we have.
  function test_s1_profile () public view {
    {
      (Fx memory f, , bytes memory proof) = loadPlain("preimage.rate1");
      (,,, Profile memory p) = this.walk(proof, initial(f), Ph.BYTECODE);
      show("preimage.rate1 (to BYTECODE)", p, proof.length);
    }
    {
      (Fx memory f, bytes memory proof) = loadSettle("stubsettle");
      (,,, Profile memory p) = this.walk(proof, initial(f), Ph.DONE);
      show("stubsettle (committed program)", p, proof.length);
    }
  }

  /**
    1] A fixture mutation is REJECTED by selector. 2] A valid proof cut short by
    the caller reads as `ProofExhausted`: the ambiguity today. 3] A stage call
    starved of gas returns empty data: RETRY.
  */
  function test_s1_classify () public view {
    (Fx memory f, string memory json, bytes memory proof) =
      loadPlain("preimage.rate4");
    uint256[] memory offs = vm.parseJsonUintArray(json, ".mutation_offset");
    uint256[] memory masks = vm.parseJsonUintArray(json, ".mutation_mask");

    // 1] Every fixture mutation, judged unit by unit on the whole unread proof.
    uint256 rejected;
    for (uint256 k = 0; k < offs.length; ++k) {
      proof[offs[k]] ^= bytes1(uint8(masks[k]));
      (Verdict v, bytes memory why) = this.judgeWhole(proof, initial(f));
      proof[offs[k]] ^= bytes1(uint8(masks[k]));
      if (v == Verdict.REJECTED) {
        ++rejected;
      } else {
        console.log("mutation %d not a named content failure", k);
        console.logBytes(why);
      }
    }
    console.log("%d of %d mutations REJECTED by selector", rejected, offs.length);
    assertEq(rejected, offs.length);

    // 2] The first unit on a front slice one scalar short of what it reads.
    bytes memory s0 = initial(f);
    (, uint256 fr, uint256 br) =
      verifier.stageOf(Ph.ANNOUNCE).trial(s0, proof, proof, "", 1);
    (Verdict v2, bytes memory why2) = this.judgeSlices(
      proof, s0, fr - 16, br, 1, 10_000_000
    );
    assertEq(bytes4(why2), ProofExhausted.selector);
    assertEq(uint256(v2), uint256(Verdict.RETRY));
    console.log("a valid proof on a short slice: ProofExhausted, judged RETRY");

    // 3] The same unit, its slices right, starved of gas.
    (Verdict v3, bytes memory why3) = this.judgeSlices(
      proof, s0, fr, br, 1, 30_000
    );
    assertEq(why3.length, 0);
    assertEq(uint256(v3), uint256(Verdict.RETRY));
    console.log("a starved call: empty revert data, judged RETRY");
  }

  /**
    Runs units on the whole unread proof until DONE or a failure. Here, where
    each slice is all the proof the cursors have not passed, `ProofExhausted` is
    a content failure exactly as in Rust (`transcript.rs`).
  */
  function judgeWhole (
    bytes calldata _proof,
    bytes memory _state
  ) external view returns (Verdict, bytes memory) {
    uint256 fpos;
    uint256 bpos = _proof.length;
    while (phaseOf(_state) != Ph.BYTECODE && phaseOf(_state) != Ph.DONE) {
      IStage st = verifier.stageOf(phaseOf(_state));
      try st.trial(_state, _proof[fpos:bpos], _proof[fpos:bpos], "", 1)
      returns (bytes memory nxt, uint256 fr, uint256 br) {
        _state = nxt;
        fpos += fr;
        bpos -= br;
      } catch (bytes memory why) {
        if (bytes4(why) == ProofExhausted.selector) {
          return (Verdict.REJECTED, why);
        }
        return (judgeC.classify(why), why);
      }
    }
    if (fpos != bpos) {
      return (Verdict.REJECTED, abi.encodeWithSelector(ProofNotConsumed.selector));
    }
    return (Verdict.ACCEPT_SO_FAR, "");
  }

  function judgeSlices (
    bytes calldata _proof,
    bytes calldata _state,
    uint256 _front,
    uint256 _back,
    uint256 _units,
    uint256 _gas
  ) external view returns (Verdict, bytes memory) {
    IStage st = verifier.stageOf(phaseOf(_state));
    return judgeC.judge(
      st, _state, _proof[0:_front], _proof[_proof.length - _back:], _units,
      _gas
    );
  }

  /**
    The fingerprint: two upload cuts give one fingerprint; a session whose
    cuts are random authenticates every window it reads against it, and a
    tampered window reverts before any unit runs.
  */
  function test_s1_fingerprint () public {
    (Fx memory f, bytes memory proof) = loadSettle("stubsettle");
    uint256 n = proof.length;

    // Two upload cuts, whole blocks but the last.
    (bytes32 c1, uint256 n1) = Fp.absorbChunk(0, 0, proof);
    bytes32 c2;
    uint256 n2;
    for (uint256 at = 0; at < n; at += 5 * Fp.B) {
      uint256 end = at + 5 * Fp.B < n ? at + 5 * Fp.B : n;
      bytes memory chunk = new bytes(end - at);
      for (uint256 k = 0; k < chunk.length; ++k) chunk[k] = proof[at + k];
      (c2, n2) = Fp.absorbChunk(c2, n2, chunk);
    }
    assertEq(c1, c2);
    assertEq(n1, n2);

    bytes32[] memory hashes = new bytes32[]((n + Fp.B - 1) / Fp.B);
    for (uint256 k = 0; k < hashes.length; ++k) {
      uint256 len = k * Fp.B + Fp.B <= n ? Fp.B : n - k * Fp.B;
      bytes32 h;
      assembly ("memory-safe") {
        h := keccak256(add(add(proof, 32), mul(k, 2048)), len)
      }
      hashes[k] = h;
    }
    (uint256 txs, uint256 authGas) =
      this.session(proof, initial(f), hashes, c1, uint256(keccak256("cut")));
    console.log(
      "stubsettle: %d advances at random cuts, all windows authenticated", txs
    );
    console.log("  costliest authentication: %d gas", authGas);

    // A window with a flipped byte is not the upload's: a revert, no verdict.
    bytes memory bad = new bytes(Fp.B);
    for (uint256 k = 0; k < Fp.B; ++k) bad[k] = proof[k];
    bad[100] ^= 0x01;
    vm.expectRevert(Fp.WindowNotUploaded.selector);
    this.auth(c1, n, hashes, bad, 0);
  }

  function auth (
    bytes32 _root,
    uint256 _n,
    bytes32[] calldata _hashes,
    bytes calldata _window,
    uint256 _first
  ) external pure {
    Fp.authenticate(_root, _n, _hashes, _window, _first);
  }

  /**
    A session in the proposed shape: each advance picks a random number of
    units, sends the whole blocks that cover what they read, and the stages
    read from those windows at the session's two cursors.
  */
  function session (
    bytes calldata _proof,
    bytes memory _state,
    bytes32[] calldata _hashes,
    bytes32 _root,
    uint256 _seed
  ) external view returns (uint256 txs, uint256 authGas) {
    uint256 n = _proof.length;
    uint256 fpos;
    uint256 bpos = n;
    while (phaseOf(_state) != Ph.DONE) {
      IStage st = verifier.stageOf(phaseOf(_state));
      _seed = uint256(keccak256(abi.encode(_seed)));
      uint256 want = 1 + _seed % 6;

      // Plan: how far the units of one stage read (the caller's business).
      uint256 units;
      uint256 fr;
      uint256 br;
      bytes memory s = _state;
      while (units < want && phaseOf(s) != Ph.DONE
        && verifier.stageOf(phaseOf(s)) == st) {
        (bytes memory nxt, uint256 a, uint256 b) = st.trial(
          s, _proof[fpos + fr:bpos - br], _proof[fpos + fr:bpos - br], "", 1
        );
        (s, fr, br, units) = (nxt, fr + a, br + b, units + 1);
      }

      // The windows: whole blocks covering [fpos, fpos+fr) and [bpos-br, bpos).
      uint256 fa = fpos / Fp.B;
      uint256 fb = (fpos + fr + Fp.B - 1) / Fp.B;
      uint256 ba = (bpos - br) / Fp.B;
      uint256 bb = (bpos + Fp.B - 1) / Fp.B;
      bytes calldata fw = _proof[fa * Fp.B:min(fb * Fp.B, n)];
      bytes calldata bw = _proof[ba * Fp.B:min(bb * Fp.B, n)];
      uint256 g = gasleft();
      this.auth(_root, n, _hashes, fw, fa);
      this.auth(_root, n, _hashes, bw, ba);
      g -= gasleft();
      if (g > authGas) authGas = g;

      // The stage reads at the cursors, inside the authenticated windows.
      _state = st.run(
        _state, fw[fpos - fa * Fp.B:fpos - fa * Fp.B + fr],
        bw[bpos - br - ba * Fp.B:bpos - ba * Fp.B], "", units
      );
      fpos += fr;
      bpos -= br;
      ++txs;
    }
    require(fpos == bpos, "ProofNotConsumed");
  }

  function min (
    uint256 a,
    uint256 b
  ) internal pure returns (uint256) {
    return a < b ? a : b;
  }

  /// `announce`'s own checks on a fabricated head: what a shape check admits.
  function admitted (
    uint256[] memory _head
  ) external pure returns (uint256 stackLog) {
    Lay.check(_head);
    (stackLog, ) = Lay.stackShape(_head);
  }

  /**
    The bus tail is the costliest honest unit (about 6.8M gas at GKR depth 15).
    Its loops grow with the GKR depth, which the announced sizes set. Take the
    honest state at `BUS_TAIL`, swap in announced sizes `announce` would admit
    and a zeta of the depth they give, and run the unit on the honest bytes:
    its proof reads do not depend on the sizes, so `BytecodeShare` still holds
    and `totals` runs in full.
  */
  function test_s1_bus_tail_worst () public view {
    (Fx memory f, , bytes memory proof) = loadPlain("preimage.rate1");
    (bytes memory st, uint256 fpos, uint256 bpos, ) =
      this.walk(proof, initial(f), Ph.BUS_TAIL);
    State memory s = abi.decode(st, (State));
    uint256 worst;
    uint256 worstMem;
    uint256 worstRows;
    uint256[40] memory byDepth;
    // Memory size and a uniform table size, each over its range.
    for (uint256 lm = 4; lm <= 30; ++lm) {
      uint256 rowWorst;
      uint256 rowDepth;
      // Every table at 2^r (big == 6), or one table at 2^r, the rest at floor.
      for (uint256 cfg = 0; cfg < 7 * 31; ++cfg) {
        uint256 r = cfg % 31;
        uint256 big = cfg / 31;
        uint256[] memory head = new uint256[](Hd.WORDS);
        for (uint256 k = 0; k < Hd.WORDS; ++k) head[k] = s.head[k];
        head[Hd.LOG_MEMORY] = lm;
        for (uint256 t = 0; t < 6; ++t) {
          head[Hd.ROWS + t] = (big == 6 || big == t) && r != 0 ? 1 << r : 0;
        }
        try this.admitted(head) returns (uint256) { } catch {
          continue;
        }
        (, uint256 depth) = Lay.busSide(Tables.PUSH, true, head);
        if (depth > rowDepth) rowDepth = depth;
        State memory s2 = abi.decode(st, (State));
        s2.head = head;
        uint256[] memory z = new uint256[](depth);
        for (uint256 k = 0; k < depth; ++k) {
          z[k] = uint256(keccak256(abi.encode(k))) >> 128;
        }
        s2.zeta = z;
        bytes memory enc = abi.encode(s2);
        uint256 g = this.unitGas(enc, proof, fpos, bpos);
        if (g > worst) (worst, worstMem, worstRows) = (g, lm, r);
        if (g > rowWorst) rowWorst = g;
        if (g > byDepth[depth]) byDepth[depth] = g;
      }
      if (lm % 2 == 0) {
        console.log("  log memory %d: worst %d gas, max depth %d", lm, rowWorst, rowDepth);
      }
    }
    for (uint256 d = 0; d < 40; ++d) {
      if (byDepth[d] != 0) console.log("  PUSH depth %d: worst %d gas", d, byDepth[d]);
    }
    console.log(
      "bus tail, worst admitted shape: %d gas (log memory %d, rows 2^%d)",
      worst, worstMem, worstRows
    );
  }

  function randomPoint (
    uint256 _n,
    uint256 _salt
  ) internal pure returns (uint256[] memory z) {
    z = new uint256[](_n);
    for (uint256 k = 0; k < _n; ++k) {
      z[k] = uint256(keccak256(abi.encode(_salt, k))) >> 128;
    }
  }

  /**
    T_CLAIMS weighs about 190 column claims by `eqAbove` over the stack's
    variables. Take the honest state at T_CLAIMS and swap in admitted sizes,
    with points of the lengths they give; the unit reads no proof bytes.
  */
  function test_s1_claims_worst () public view {
    (Fx memory f, bytes memory proof) = loadSettle("stubsettle");
    (bytes memory st, uint256 fpos, uint256 bpos, ) =
      this.walk(proof, initial(f), Ph.T_CLAIMS);
    State memory s = abi.decode(st, (State));
    console.log(
      "stubsettle: stack 2^%d, log memory %d, glue words %d", s.oodz.length,
      s.head[Hd.LOG_MEMORY], s.glue.length
    );
    uint256 worst;
    uint256 wm;
    uint256 wr;
    uint256 wsl;
    for (uint256 lm = 4; lm <= 30; ++lm) {
      for (uint256 r = 0; r <= 30; ++r) {
        uint256[] memory head = new uint256[](Hd.WORDS);
        for (uint256 k = 0; k < Hd.WORDS; ++k) head[k] = s.head[k];
        head[Hd.LOG_MEMORY] = lm;
        for (uint256 t = 0; t < 6; ++t) head[Hd.ROWS + t] = r == 0 ? 0 : 1 << r;
        uint256 sl;
        try this.admitted(head) returns (uint256 x) { sl = x; } catch {
          continue;
        }
        (, uint256 depth) = Lay.busSide(Tables.PUSH, true, head);
        State memory s2 = abi.decode(st, (State));
        s2.head = head;
        s2.zeta = randomPoint(depth, 1);
        s2.alphas = randomPoint(sl, 2);
        s2.oodz = randomPoint(sl, 3);
        s2.tpoint = randomPoint(depth > 30 ? depth : 30, 4);
        uint256 g = this.unitGas(abi.encode(s2), proof, fpos, bpos);
        if (g > worst) (worst, wm, wr, wsl) = (g, lm, r, sl);
      }
    }
    console.log(
      "T_CLAIMS, worst admitted shape: %d gas (log memory %d, rows 2^%d)",
      worst, wm, wr
    );
    console.log("  stack 2^%d", wsl);
  }

  /// The gas of one unit from `state` on the unread proof.
  function unitGas (
    bytes calldata _state,
    bytes calldata _proof,
    uint256 _fpos,
    uint256 _bpos
  ) external view returns (uint256 g) {
    IStage st = verifier.stageOf(phaseOf(_state));
    g = gasleft();
    st.trial(_state, _proof[_fpos:_bpos], _proof[_fpos:_bpos], "", 1);
    g -= gasleft();
  }

  /**
    W_CLIMB reads every Merkle path of a level in one unit. Its hashes and back
    bytes, from the WHIR config, for every admitted stack size and rate.
  */
  function test_s1_whir_climb_bound () public pure {
    uint256 worstHashes;
    uint256 worstBytes;
    uint256 wl;
    uint256 wr;
    for (uint256 rate = 1; rate <= 4; ++rate) {
      for (uint256 sl = 16; sl <= 30; ++sl) {
        uint256[] memory lv = Lay.whirConfig(sl, rate);
        uint256 remaining = sl;
        for (uint256 l = 0; l < lv.length; ++l) {
          uint256 fold = lv[l] & 0xff;
          uint256 lrate = (lv[l] >> 8) & 0xff;
          uint256 q = lv[l] >> 16;
          // The level's tree: 2^(remaining - fold + rate) leaves.
          uint256 depth = remaining - fold + lrate;
          uint256 hashes;
          uint256 siblings;
          for (uint256 h = 0; h < depth; ++h) {
            uint256 cap = 1 << (depth - h);
            uint256 nodes = q < cap ? q : cap;
            hashes += nodes;
            siblings += nodes; // at most one read sibling a node
          }
          // Leaves: 2^fold words of 8 bytes at level 0 (lanes of K), 16 bytes after.
          uint256 leafBytes = (l == 0 ? 8 : 16) << fold;
          // W_ROW reads one leaf a unit; W_CLIMB reads the siblings.
          uint256 bytes_ = 32 * siblings;
          leafBytes;
          if (l == 0 && (sl % 2 == 0)) {
            console.log(
              string.concat(
                "  rate ", vm.toString(rate), " stack ", vm.toString(sl),
                ": level 0 queries ", vm.toString(q), ", hashes <= ",
                vm.toString(hashes), ", sibling bytes <= ", vm.toString(bytes_)
              )
            );
          }
          if (hashes > worstHashes) worstHashes = hashes;
          if (bytes_ > worstBytes) (worstBytes, wl, wr) = (bytes_, sl, rate);
          remaining -= fold;
        }
      }
    }
    console.log("W_CLIMB of one level, upper bound on hashes: %d", worstHashes);
    console.log("  and on sibling bytes: %d (stack 2^%d, rate %d)", worstBytes, wl, wr);
  }

  // ---- S1c (step 7 of docs/posted-batches.md): the real aggregates at the hub's join ----

  string constant AGG = "../artifacts/posted/aggregates/aggregate-";
  string constant HUB_ROOT = "../artifacts/hub/first.json";

  /**
    An aggregate as the hub's session would open it: the join's committed
    program (the hub's iv, log bytecode, root and rate), the aggregate's public
    input, and its deferred claim read from the header cells the hub logs, each
    16 bytes one scalar (`c0` then `c1`, little-endian).
  */
  function loadAggregate (
    uint256 _n
  ) internal view returns (Fx memory f, bytes memory proof) {
    string memory hubJson = vm.readFile(HUB_ROOT);
    f.iv = vm.parseJsonBytes32(hubJson, ".iv");
    f.logBytecode = vm.parseJsonUint(hubJson, ".log_bytecode");
    f.root = vm.parseJsonBytes32(hubJson, ".root");
    f.programRate = vm.parseJsonUint(hubJson, ".program_log_inv_rate");
    string memory json = vm.readFile(string.concat(AGG, vm.toString(_n), ".json"));
    f.publicInput = vm.parseJsonBytes32(json, ".public_input");
    bytes memory header = vm.parseJsonBytes(json, ".header");
    // 24 bytes a word, little-endian, then zeros to a whole 16-byte cell (`Judge.claimOf`).
    f.claim = new uint256[](header.length / 24);
    for (uint256 k = 0; k < f.claim.length; ++k) {
      uint256 x;
      for (uint256 b = 0; b < 24; ++b) {
        x |= uint256(uint8(header[24 * k + b])) << (8 * b);
      }
      f.claim[k] = x;
    }
    proof = vm.readFileBinary(string.concat(AGG, vm.toString(_n), ".proof"));
  }

  /**
    Each real aggregate, unit by unit to where session 1 ends: the program
    opening (`Ph.PROGRAM`), which an aggregate leaves to session 2 at its
    deferred claim. The cursors meet there, and every unit is under the cap.
  */
  function test_s1c_aggregates_profile () public view {
    uint256[3] memory sizes = [uint256(1), 16, 17];
    for (uint256 k = 0; k < 3; ++k) {
      (Fx memory f, bytes memory proof) = loadAggregate(sizes[k]);
      (bytes memory st, uint256 fpos, uint256 bpos, Profile memory p) =
        this.walk(proof, initial(f), Ph.PROGRAM);
      show(string.concat("aggregate of ", vm.toString(sizes[k])), p, proof.length);
      assertEq(fpos, bpos, "the cursors meet: every byte read");
      assertEq(phaseOf(st), Ph.PROGRAM);
      for (uint256 ph = 0; ph < 29; ++ph) {
        assertLt(p.gas[ph], TX_GAS_CAP, "every honest unit is under the cap");
      }
    }
  }

  /// The aggregate's state at `_phase`, its cursors, and its proof.
  function aggregateAt (
    uint256 _n,
    uint256 _phase
  ) internal view returns (bytes memory st, uint256 fpos, uint256 bpos, bytes memory proof) {
    Fx memory f;
    (f, proof) = loadAggregate(_n);
    (st, fpos, bpos, ) = this.walk(proof, initial(f), _phase);
  }

  /**
    BUS_TAIL at the hub's own log bytecode (19), on the 16-message aggregate's
    state, over every admitted shape: S1 scanned it at `preimage`'s log
    bytecode of 4 only.
  */
  function test_s1c_bus_tail_at_the_join () public view {
    (bytes memory st, uint256 fpos, uint256 bpos, bytes memory proof) = aggregateAt(16, Ph.BUS_TAIL);
    State memory s = abi.decode(st, (State));
    uint256 worst;
    uint256 worstDepth;
    uint256[40] memory byDepth;
    for (uint256 lm = 4; lm <= 30; ++lm) {
      for (uint256 cfg = 0; cfg < 7 * 31; ++cfg) {
        uint256 r = cfg % 31;
        uint256 big = cfg / 31;
        uint256[] memory head = new uint256[](Hd.WORDS);
        for (uint256 k = 0; k < Hd.WORDS; ++k) head[k] = s.head[k];
        head[Hd.LOG_MEMORY] = lm;
        for (uint256 t = 0; t < 6; ++t) {
          head[Hd.ROWS + t] = (big == 6 || big == t) && r != 0 ? 1 << r : 0;
        }
        try this.admitted(head) returns (uint256) { } catch {
          continue;
        }
        (, uint256 depth) = Lay.busSide(Tables.PUSH, true, head);
        State memory s2 = abi.decode(st, (State));
        s2.head = head;
        s2.zeta = randomPoint(depth, 7);
        uint256 g = this.unitGas(abi.encode(s2), proof, fpos, bpos);
        if (g > byDepth[depth]) byDepth[depth] = g;
        if (g > worst) (worst, worstDepth) = (g, depth);
      }
    }
    for (uint256 d = 0; d < 40; ++d) {
      if (byDepth[d] != 0) console.log("  PUSH depth %d: worst %d gas", d, byDepth[d]);
    }
    console.log("bus tail at the join, worst admitted: %d gas at PUSH depth %d", worst, worstDepth);
  }

  /**
    T_CLAIMS and T_RING at every admitted uniform shape, from the 16-message
    aggregate's state: neither reads proof bytes, and both grow with the stack
    and the tables. S1 measured T_CLAIMS on `stubsettle` and estimated T_RING.
  */
  function test_s1c_claims_and_ring_at_the_join () public view {
    uint256[2] memory phases = [Ph.T_CLAIMS, Ph.T_RING];
    for (uint256 i = 0; i < 2; ++i) {
      (bytes memory st, uint256 fpos, uint256 bpos, bytes memory proof) = aggregateAt(16, phases[i]);
      State memory s = abi.decode(st, (State));
      uint256 worst;
      uint256 failed;
      uint256 wm;
      uint256 wr;
      for (uint256 lm = 4; lm <= 30; ++lm) {
        for (uint256 r = 0; r <= 30; ++r) {
          uint256[] memory head = new uint256[](Hd.WORDS);
          for (uint256 k = 0; k < Hd.WORDS; ++k) head[k] = s.head[k];
          head[Hd.LOG_MEMORY] = lm;
          for (uint256 t = 0; t < 6; ++t) head[Hd.ROWS + t] = r == 0 ? 0 : 1 << r;
          uint256 sl;
          try this.admitted(head) returns (uint256 x) { sl = x; } catch {
            continue;
          }
          (, uint256 depth) = Lay.busSide(Tables.PUSH, true, head);
          State memory s2 = abi.decode(st, (State));
          s2.head = head;
          s2.zeta = randomPoint(depth, 1);
          s2.alphas = randomPoint(sl, 2);
          s2.oodz = randomPoint(sl, 3);
          s2.tpoint = randomPoint(depth > 30 ? depth : 30, 4);
          try this.unitGas(abi.encode(s2), proof, fpos, bpos) returns (uint256 g) {
            if (g > worst) (worst, wm, wr) = (g, lm, r);
          } catch {
            ++failed;
          }
        }
      }
      console.log(
        string.concat(
          i == 0 ? "T_CLAIMS" : "T_RING", " at the join, worst admitted: ",
          vm.toString(worst), " gas (log memory ", vm.toString(wm), ", rows 2^",
          vm.toString(wr), "); shapes the unit refused: ", vm.toString(failed)
        )
      );
    }
  }

  /**
    Session 2 on each real aggregate: session 1's state at `Ph.PROGRAM` holds
    the bus's point and value the native opening was made at; the opening,
    walked from `Init.opening` to DONE, sends the bus's value and the header's,
    and the cursors meet. Every unit is under the cap.
  */
  function test_s7_session_two () public view {
    uint256[3] memory sizes = [uint256(1), 16, 17];
    for (uint256 i = 0; i < 3; ++i) {
      (Fx memory f, bytes memory proof) = loadAggregate(sizes[i]);
      (bytes memory st1, , , ) = this.walk(proof, initial(f), Ph.PROGRAM);
      State memory s1 = abi.decode(st1, (State));
      string memory json = vm.readFile(string.concat("../artifacts/posted/aggregates/opening-", vm.toString(sizes[i]), ".json"));
      uint256[] memory bus = vm.parseJsonUintArray(json, ".bus_point");
      uint256 busValue = vm.parseJsonUint(json, ".bus_value");
      uint256 lb = s1.head[Hd.LOG_BYTECODE];
      for (uint256 k = 0; k < bus.length; ++k) {
        assertEq(k < lb ? s1.zeta[k] : s1.bslot[k - lb], bus[k], "session 1 leaves the bus's point");
      }
      assertEq(s1.head[Hd.BYTECODE_VALUE], busValue, "and its value");
      bytes memory opening = vm.readFileBinary(string.concat("../artifacts/posted/aggregates/opening-", vm.toString(sizes[i]), ".proof"));
      bytes memory st2 = Init.opening(f.iv, f.logBytecode, f.root, f.programRate, f.publicInput, bus, f.claim);
      (bytes memory end, uint256 fpos, uint256 bpos, Profile memory p) = this.walk(opening, st2, Ph.DONE);
      show(string.concat("session 2 of the aggregate of ", vm.toString(sizes[i])), p, opening.length);
      assertEq(fpos, bpos, "the opening's cursors meet");
      State memory s2 = abi.decode(end, (State));
      assertEq(s2.head[Hd.SENT_BUS], busValue, "the opening sends the bus's value");
      assertEq(s2.head[Hd.SENT_DEFER], f.claim[f.claim.length - 1], "and the header's");
      for (uint256 ph = 0; ph < 29; ++ph) {
        assertLt(p.gas[ph], TX_GAS_CAP, "every unit of session 2 is under the cap");
      }
    }
  }
}
