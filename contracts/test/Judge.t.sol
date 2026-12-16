// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { HubHarness } from "./fakes/HubHarness.sol";
import { Judge, NoSession, WindowNotUploaded } from "../src/hub/Judge.sol";
import { OutOfCaps } from "../src/hub/Caps.sol";
import { Uploads } from "../src/hub/Uploads.sol";
import "../src/verifier/Errors.sol";
import { State, Ph, Hd } from "../src/verifier/S.sol";
import { IStage } from "../src/verifier/Stage.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  The L1 judge (step 7 of `docs/posted-batches.md`) over the real aggregates of
  `artifacts/posted/aggregates`, through the hub's own program: session 1 over
  windows of the upload and session 2 over an opening accept each aggregate;
  every case of the corpus (`artifacts/posted/corpus.json`), made again here
  from its mutation, is rejected through session 1 at windows of random sizes.
*/
contract JudgeTest is Test {

  HubHarness hub;
  Judge judge;
  Uploads uploads;
  uint256 constant B = 4096;
  address constant POSTER = address(0xb0b);
  string constant DIR = "../artifacts/posted/aggregates/";
  uint256 nonce;
  uint256 seed = 7;

  function setUp () public {
    string memory hubJson = vm.readFile("../artifacts/hub/first.json");
    Verifier verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );
    hub = new HubHarness(verifier, Program({
      iv: vm.parseJsonBytes32(hubJson, ".iv"),
      logBytecode: vm.parseJsonUint(hubJson, ".log_bytecode"),
      root: vm.parseJsonBytes32(hubJson, ".root"),
      logInvRate: vm.parseJsonUint(hubJson, ".program_log_inv_rate")
    }));
    judge = hub.judge();
    uploads = hub.uploads();
  }

  /// Upload `proof` and record a batch over it with `header` and `word`, as `postMessages` would.
  function post (
    bytes memory _proof,
    bytes memory _header,
    bytes32 _word
  ) internal returns (bytes32 _batch, bytes32 _upload) {
    ++nonce;
    vm.startPrank(POSTER);
    for (uint256 at = 0; at < _proof.length; at += 24 * B) {
      uint256 end = at + 24 * B < _proof.length ? at + 24 * B : _proof.length;
      uploads.append(nonce, this.slice(_proof, at, end));
    }
    uploads.close(nonce);
    vm.stopPrank();
    _upload = uploads.id(POSTER, nonce);
    (bytes32 _fingerprint, ) = uploads.closed(_upload);
    _batch = keccak256(abi.encodePacked(_upload, _fingerprint, keccak256(_header), _word, bytes32(uint256(0xe))));
    hub.stubPost(_upload, _batch);
    judge.open(_batch, _upload, _header, _word, bytes32(uint256(0xe)));
  }

  /// `post`, from outside: an upload the caps refuse reverts here.
  function postFromOutside (
    bytes memory _proof,
    bytes memory _header,
    bytes32 _word
  ) external returns (bytes32 _batch) {
    (_batch, ) = post(_proof, _header, _word);
  }

  function slice (bytes calldata _b, uint256 _from, uint256 _to) external pure returns (bytes memory) {
    return _b[_from:_to];
  }

  function hashes (bytes memory _proof) internal view returns (bytes32[] memory h) {
    h = new bytes32[]((_proof.length + B - 1) / B);
    for (uint256 k = 0; k < h.length; ++k) {
      uint256 end = (k + 1) * B < _proof.length ? (k + 1) * B : _proof.length;
      h[k] = keccak256(this.slice(_proof, k * B, end));
    }
  }

  function random (uint256 _below) internal returns (uint256) {
    seed = uint256(keccak256(abi.encode(seed)));
    return seed % _below;
  }

  /// Where a run of session 1 stands.
  struct Run {
    bytes32 batch;
    bytes state;
    uint256 fpos;
    uint256 bpos;
    uint256 nblocks;
    uint256 gasUsed;
    /// The largest advance: its calldata in bytes, and its gas as a transaction (intrinsic, calldata, execution).
    uint256 maxBytes;
    uint256 maxTx;
  }

  /**
    Session 1 to its end: windows of `blocks` blocks around each cursor, `units`
    units a call, a window widened on `SliceShort` and a call past its stage's
    last unit run again one unit at a time. Returns the final state, or empty if
    a verdict was recorded; the gas it took in all.
  */
  function runOne (
    bytes32 _batch,
    bytes memory _state,
    bytes memory _proof,
    uint256 _blocks,
    uint256 _units
  ) internal returns (bytes memory, uint256) {
    bytes32[] memory h = hashes(_proof);
    Run memory r = Run(_batch, _state, 0, _proof.length, h.length, 0, 0, 0);
    for (uint256 calls = 0; calls < 4000; ++calls) {
      if (hub.verdicts(_batch) != 0) {
        return ("", r.gasUsed);
      }
      uint256 units = call(r, h, _proof, _blocks, _units);
      if (hub.verdicts(_batch) != 0) {
        return ("", r.gasUsed);
      }
      (r.state, r.fpos, r.bpos) = this.replay(r.state, _proof, r.fpos, r.bpos, units);
      if (judge.sessions(_batch) == bytes32(uint256(1))) {
        return (r.state, r.gasUsed);
      }
    }
    revert("session 1 did not end");
  }

  /// One advance, retried with wider windows or one unit as the judge asks. The units it ran.
  function call (
    Run memory r,
    bytes32[] memory h,
    bytes memory _proof,
    uint256 _wide,
    uint256 _units
  ) internal returns (uint256) {
    // A planner's windows: the blocks the units read, from a replay of them here; a proof whose units fail has
    // none, and its windows double until the judge decides.
    uint256 fNeed;
    uint256 bNeed;
    bool planned;
    try this.replay(r.state, _proof, r.fpos, r.bpos, _units) returns (bytes memory, uint256 f2, uint256 b2) {
      (fNeed, bNeed, planned) = (f2 - r.fpos, r.bpos - b2, true);
    } catch {}
    while (true) {
      Judge.Cut memory c;
      (c.fpos, c.bpos) = (r.fpos, r.bpos);
      c.fa = r.fpos / B;
      uint256 bEnd = r.bpos == 0 ? 0 : (r.bpos + B - 1) / B;
      uint256 fEnd;
      if (planned) {
        fEnd = (r.fpos + fNeed + B - 1) / B;
        if (fEnd <= c.fa) fEnd = c.fa + 1;
        if (fEnd > r.nblocks) fEnd = r.nblocks;
        c.ba = (r.bpos - bNeed) / B;
        if (c.ba >= bEnd && bEnd > 0) c.ba = bEnd - 1;
      } else {
        fEnd = c.fa + _wide < r.nblocks ? c.fa + _wide : r.nblocks;
        c.ba = bEnd > _wide ? bEnd - _wide : 0;
      }
      bytes memory front = this.slice(_proof, c.fa * B, fEnd * B < _proof.length ? fEnd * B : _proof.length);
      bytes memory back = this.slice(_proof, c.ba * B, bEnd * B < _proof.length ? bEnd * B : _proof.length);
      uint256 g = gasleft();
      try judge.advance(r.batch, r.state, c, h, front, back, _units) {
        uint256 used = g - gasleft();
        r.gasUsed += used;
        bytes memory data = abi.encodeCall(judge.advance, (r.batch, r.state, c, h, front, back, _units));
        uint256 tx = 21_000 + calldataGas(data) + used;
        if (data.length > r.maxBytes) r.maxBytes = data.length;
        if (tx > r.maxTx) r.maxTx = tx;
        return _units;
      } catch (bytes memory why) {
        if (bytes4(why) == SliceShort.selector && _wide < r.nblocks) {
          _wide *= 2;
          planned = false;
          continue;
        }
        if (bytes4(why) == WrongStage.selector && _units > 1) {
          _units = 1;
          continue;
        }
        assembly ("memory-safe") {
          revert(add(why, 32), mload(why))
        }
      }
    }
    return _units;
  }

  /// Calldata's gas: 16 a nonzero byte, 4 a zero one.
  function calldataGas (bytes memory _data) internal pure returns (uint256 g) {
    for (uint256 k = 0; k < _data.length; ++k) {
      g += _data[k] == 0 ? 4 : 16;
    }
  }

  /**
    Every advance of session 1 at one unit a call, its windows as narrow as the
    judge takes, on the largest aggregate: each is a transaction under the gas
    cap (16,777,216, calldata included) and under the 131,072 bytes the public
    pool takes.
  */
  function test_every_advance_fits_a_transaction () public {
    (bytes memory proof, bytes memory header, bytes32 w) = load(16);
    (bytes32 batch, ) = post(proof, header, w);
    bytes32[] memory h = hashes(proof);
    Run memory r = Run(batch, judge.initialState(header, w), 0, proof.length, h.length, 0, 0, 0);
    while (judge.sessions(batch) != bytes32(uint256(1))) {
      uint256 units = call(r, h, proof, 1, 1);
      (r.state, r.fpos, r.bpos) = this.replay(r.state, proof, r.fpos, r.bpos, units);
    }
    console.log("session 1, one unit a call: the largest advance %d bytes, %d gas as a transaction", r.maxBytes, r.maxTx);
    assertLt(r.maxTx, 16_777_216, "every advance under the gas cap");
    assertLt(r.maxBytes, 131_072, "every advance under the pool's size");
  }

  /// The units the judge just ran, run again here to learn where the cursors went.
  function replay (
    bytes calldata _state,
    bytes calldata _proof,
    uint256 _fpos,
    uint256 _bpos,
    uint256 _units
  ) external view returns (bytes memory next, uint256, uint256) {
    IStage st = hub.verifier().stageOf(uint256(bytes32(_state[32:64])));
    (bytes memory n, uint256 fr, uint256 br) = st.trial(_state, _proof[_fpos:_bpos], _proof[_fpos:_bpos], "", _units);
    return (n, _fpos + fr, _bpos - br);
  }

  /// Session 2 over `opening`, one unit a chunk, its chunks pinned by a link chain. The gas it took.
  function runTwo (
    bytes32 _batch,
    bytes memory _claimed,
    bytes memory _header,
    bytes memory _opening
  ) internal returns (uint256 gasUsed) {
    bytes memory st = judge.openingState(_claimed, _header);
    // The chunks: each unit's exact slices.
    bytes[] memory states = new bytes[](600);
    bytes[] memory fronts = new bytes[](600);
    bytes[] memory backs = new bytes[](600);
    uint256 n;
    uint256 fpos;
    uint256 bpos = _opening.length;
    while (uint256(bytes32(this.word(st, 1))) != Ph.DONE) {
      IStage stage = hub.verifier().stageOf(uint256(bytes32(this.word(st, 1))));
      (bytes memory nxt, uint256 fr, uint256 br) =
        stage.trial(st, this.slice(_opening, fpos, bpos), this.slice(_opening, fpos, bpos), "", 1);
      states[n] = st;
      fronts[n] = this.slice(_opening, fpos, fpos + fr);
      backs[n] = this.slice(_opening, bpos - br, bpos);
      (fpos, bpos, st) = (fpos + fr, bpos - br, nxt);
      ++n;
    }
    bytes32[] memory links = new bytes32[](n + 1);
    for (uint256 k = n; k > 0; --k) {
      links[k - 1] = keccak256(abi.encode(keccak256(fronts[k - 1]), keccak256(backs[k - 1]), uint256(1), links[k]));
    }
    judge.openTwo(_batch, _claimed, _header, links[0]);
    for (uint256 k = 0; k < n; ++k) {
      bool last = k + 1 == n;
      uint256 g = gasleft();
      judge.advanceTwo(
        _batch, links[0], states[k], fronts[k], backs[k], 1, links[k + 1],
        last ? _claimed : bytes(""), last ? _header : bytes("")
      );
      gasUsed += g - gasleft();
    }
  }

  function word (bytes calldata _b, uint256 _k) external pure returns (bytes32) {
    return bytes32(_b[32 * _k:32 * _k + 32]);
  }

  function load (uint256 _n) internal view returns (bytes memory proof, bytes memory header, bytes32 w) {
    string memory json = vm.readFile(string.concat(DIR, "aggregate-", vm.toString(_n), ".json"));
    header = vm.parseJsonBytes(json, ".header");
    w = vm.parseJsonBytes32(json, ".word");
    proof = vm.readFileBinary(string.concat(DIR, "aggregate-", vm.toString(_n), ".proof"));
  }

  /// Each real aggregate is accepted on L1 alone: session 1 to the claim, session 2 to the verdict.
  function test_the_judge_accepts_each_aggregate () public {
    uint256[3] memory sizes = [uint256(1), 16, 17];
    for (uint256 i = 0; i < 3; ++i) {
      (bytes memory proof, bytes memory header, bytes32 w) = load(sizes[i]);
      (bytes32 batch, ) = post(proof, header, w);
      (bytes memory claimed, uint256 one) = runOne(batch, judge.initialState(header, w), proof, 2, 4);
      assertEq(judge.sessions(batch), bytes32(uint256(1)), "session 1 reaches the claim");
      assertEq(hub.verdicts(batch), 0);
      bytes memory opening = vm.readFileBinary(string.concat(DIR, "opening-", vm.toString(sizes[i]), ".proof"));
      uint256 two = runTwo(batch, claimed, header, opening);
      assertEq(hub.verdicts(batch), hub.ACCEPTED(), "session 2 accepts");
      console.log("aggregate of %d: session 1 %d gas, session 2 %d gas", sizes[i], one, two);
    }
  }

  /**
    Units past the end of a valid proof never reject it: the node's bytes end
    at DONE, and a unit past it is the caller's error (`WrongStage`), retried,
    never a verdict. One call of a thousand units from the start, and one from
    the last stage, both revert and record nothing.
  */
  function test_extra_units_never_reject_a_valid_batch () public {
    (bytes memory proof, bytes memory header, bytes32 w) = load(1);
    (bytes32 batch, ) = post(proof, header, w);
    bytes32[] memory h = hashes(proof);
    Judge.Cut memory c;
    (c.fpos, c.bpos, c.fa, c.ba) = (0, proof.length, 0, 0);
    bytes memory first = judge.initialState(header, w);
    vm.expectRevert();
    judge.advance(batch, first, c, h, proof, proof, 1000);
    assertEq(hub.verdicts(batch), 0, "nothing recorded");
    // Walk to the last stage one unit at a time, then ask for a thousand.
    bytes memory st = judge.initialState(header, w);
    uint256 fpos;
    uint256 bpos = proof.length;
    while (uint256(bytes32(this.word(st, 1))) < Ph.T_SUMCHECK) {
      (st, fpos, bpos) = this.replay(st, proof, fpos, bpos, 1);
    }
    (bytes32 batch2, ) = post(proof, header, w);
    Run memory r = Run(batch2, judge.initialState(header, w), 0, proof.length, h.length, 0, 0, 0);
    while (uint256(bytes32(this.word(r.state, 1))) < Ph.T_SUMCHECK) {
      uint256 units = call(r, h, proof, h.length, 1);
      (r.state, r.fpos, r.bpos) = this.replay(r.state, proof, r.fpos, r.bpos, units);
    }
    (c.fpos, c.bpos, c.fa, c.ba) = (r.fpos, r.bpos, 0, 0);
    vm.expectRevert();
    judge.advance(batch2, r.state, c, h, proof, proof, 1000);
    assertEq(hub.verdicts(batch2), 0, "nothing recorded past the end either");
    uint256 units2 = call(r, h, proof, h.length, 1);
    assertEq(units2, 1);
  }

  /// A window of other bytes is refused before any unit runs, and a session not where the call says.
  function test_windows_and_seals_are_authenticated () public {
    (bytes memory proof, bytes memory header, bytes32 w) = load(1);
    (bytes32 batch, ) = post(proof, header, w);
    bytes memory st = judge.initialState(header, w);
    bytes32[] memory h = hashes(proof);
    Judge.Cut memory cut;
    (cut.fpos, cut.bpos, cut.fa, cut.ba) = (0, proof.length, 0, h.length - 1);
    bytes memory front = this.slice(proof, 0, 2 * B);
    bytes memory back = this.slice(proof, (h.length - 1) * B, proof.length);
    bytes memory forged = this.slice(proof, 0, 2 * B);
    forged[100] ^= 0x01;
    vm.expectRevert(WindowNotUploaded.selector);
    judge.advance(batch, st, cut, h, forged, back, 1);
    h[3] ^= bytes32(uint256(1));
    vm.expectRevert(WindowNotUploaded.selector);
    judge.advance(batch, st, cut, h, front, back, 1);
    h[3] ^= bytes32(uint256(1));
    cut.fpos = 16;
    vm.expectRevert(NoSession.selector);
    judge.advance(batch, st, cut, h, front, back, 1);
  }

  /**
    Valid aggregates proven at rates 1, 2 and 3 (`aggregate-1-rate<r>`): the
    native verifier and the batch node's guest accept each, but each is outside
    the caps, which pin the rate to 4; the hub never takes its upload, so no
    batch exists for any verifier to judge.
  */
  function test_a_valid_aggregate_off_the_caps_is_never_uploaded () public {
    for (uint256 r = 1; r <= 3; ++r) {
      string memory name = string.concat(DIR, "aggregate-1-rate", vm.toString(r));
      string memory json = vm.readFile(string.concat(name, ".json"));
      assertTrue(vm.parseJsonBool(json, ".native") && vm.parseJsonBool(json, ".guest"), "valid natively and in the guest");
      assertFalse(vm.parseJsonBool(json, ".caps"), "outside the caps");
      bytes memory first = this.slice(vm.readFileBinary(string.concat(name, ".proof")), 0, 4 * B);
      vm.prank(POSTER);
      vm.expectRevert(OutOfCaps.selector);
      uploads.append(100 + r, first);
    }
  }

  /// Apply a corpus case's mutation to the proof or the header.
  function mutate (
    string memory _json,
    string memory _at,
    bytes memory _proof,
    bytes memory _header
  ) internal pure returns (bytes memory p, bytes memory h) {
    (p, h) = (_proof, _header);
    string memory op = vm.parseJsonString(_json, string.concat(_at, ".mutation.op"));
    bytes32 o = keccak256(bytes(op));
    if (o == keccak256("flip")) {
      uint256 at = vm.parseJsonUint(_json, string.concat(_at, ".mutation.at"));
      p = bytes.concat(_proof);
      p[at] = bytes1(uint8(p[at]) ^ uint8(vm.parseJsonUint(_json, string.concat(_at, ".mutation.mask"))));
    } else if (o == keccak256("delete")) {
      uint256 at = vm.parseJsonUint(_json, string.concat(_at, ".mutation.at"));
      uint256 len = vm.parseJsonUint(_json, string.concat(_at, ".mutation.len"));
      uint256 end = at + len < _proof.length ? at + len : _proof.length;
      p = bytes.concat(cut(_proof, 0, at), cut(_proof, end, _proof.length));
    } else if (o == keccak256("insert")) {
      uint256 at = vm.parseJsonUint(_json, string.concat(_at, ".mutation.at"));
      p = bytes.concat(cut(_proof, 0, at), vm.parseJsonBytes(_json, string.concat(_at, ".mutation.bytes")), cut(_proof, at, _proof.length));
    } else if (o == keccak256("truncate")) {
      p = cut(_proof, 0, vm.parseJsonUint(_json, string.concat(_at, ".mutation.len")));
    } else if (o == keccak256("append")) {
      p = bytes.concat(_proof, vm.parseJsonBytes(_json, string.concat(_at, ".mutation.bytes")));
    } else if (o == keccak256("header")) {
      uint256 c = vm.parseJsonUint(_json, string.concat(_at, ".mutation.cell"));
      h = bytes.concat(_header);
      // Word c's low byte: a header is 24 bytes a word.
      h[24 * c] = bytes1(uint8(h[24 * c]) ^ uint8(vm.parseJsonUint(_json, string.concat(_at, ".mutation.mask"))));
    } else if (o == keccak256("announce")) {
      uint256 s = vm.parseJsonUint(_json, string.concat(_at, ".mutation.scalar"));
      uint256 v = vm.parseUint(vm.parseJsonString(_json, string.concat(_at, ".mutation.value")));
      p = bytes.concat(_proof);
      // The scalar's 24 bytes: the value's 16 low, then zeros.
      for (uint256 b = 0; b < 24; ++b) {
        p[24 * s + b] = b < 16 ? bytes1(uint8(v >> (8 * b))) : bytes1(0);
      }
    } else {
      revert("an unknown mutation");
    }
  }

  function cut (bytes memory _b, uint256 _from, uint256 _to) internal pure returns (bytes memory c) {
    c = new bytes(_to - _from);
    for (uint256 k = _from; k < _to; ++k) {
      c[k - _from] = _b[k];
    }
  }

  /**
    The corpus's Solidity leg: every case, made again from its mutation, is
    REJECTED through session 1 at windows of random sizes and random units a
    call; none reverts for good, none is accepted. A case the caps refuse at
    upload makes no batch. In four ranges, each a test: one test's gas runs out
    before 332 sessions do.
  */
  function test_the_judge_rejects_the_corpus_0_to_80 () public {
    corpus(0, 80);
  }

  function test_the_judge_rejects_the_corpus_80_to_160 () public {
    corpus(80, 160);
  }

  function test_the_judge_rejects_the_corpus_160_to_240 () public {
    corpus(160, 240);
  }

  function test_the_judge_rejects_the_corpus_240_on () public {
    corpus(240, 1000);
  }

  function corpus (uint256 from, uint256 to) internal {
    string memory json = vm.readFile("../artifacts/posted/corpus.json");
    uint256 rejected;
    uint256 refusedAtUpload;
    for (uint256 k = from; k < to; ++k) {
      string memory at = string.concat(".cases[", vm.toString(k), "]");
      if (!vm.keyExistsJson(json, at)) {
        break;
      }
      uint256 n = vm.parseJsonUint(json, string.concat(at, ".aggregate"));
      (bytes memory proof, bytes memory header, bytes32 w) = load(n);
      (bytes memory p, bytes memory h) = mutate(json, at, proof, header);
      if (p.length == 0) {
        // An empty upload cannot be posted at all (`Uploads.EmptyUpload`): no batch.
        continue;
      }
      bytes32 batch;
      try this.postFromOutside(p, h, w) returns (bytes32 b) {
        batch = b;
      } catch (bytes memory why) {
        // A shape outside the caps is never uploaded: no batch, nothing to judge.
        bytes4 e = bytes4(why);
        assertTrue(
          e == OutOfCaps.selector || e == AnnouncedTableSizes.selector || e == CommittedSize.selector,
          "an upload refused for its shape alone"
        );
        ++refusedAtUpload;
        continue;
      }
      runOne(batch, judge.initialState(h, w), p, 1 + random(4), 1 + random(6));
      assertEq(
        hub.verdicts(batch), hub.REJECTED(),
        string.concat("case ", vm.toString(k), " is rejected: ", vm.parseJsonString(json, string.concat(at, ".case")))
      );
      ++rejected;
    }
    console.log("corpus cases rejected through session 1: %d; refused at upload, out of the caps: %d", rejected, refusedAtUpload);
  }
}
