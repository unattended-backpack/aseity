// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import {
  Hub, Fact, Level, Step as Move, Entry, UnknownBatch, Contrary, LateFact
} from "../src/hub/Hub.sol";
import { Uploads } from "../src/hub/Uploads.sol";
import { Posted } from "../src/hub/Posted.sol";
import { Codec } from "../src/machine/Codec.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { HubHarness } from "./fakes/HubHarness.sol";
import { Test } from "forge-std/Test.sol";

contract Believer {
  function verifiedCommitted (bytes32, bytes32, bytes32, bytes32) external pure returns (bool) {
    return true;
  }
}

/**
  Step 5 of `docs/posted-batches.md`, with every root believed: a settlement that
  states a batch's fact gives it the verdict `ACCEPTED`; a stand-in records
  `REJECTED`; the first verdict stands; and a step folds a batch's marker only
  once the batch has a verdict, its inbox word chaining the verdicts of the
  batches it crosses, at most `MAX_STEP_BATCHES` of them.
*/
contract PostedVerdictsTest is Test {

  HubHarness hub;
  Uploads uploads;
  bytes32 constant KIND = keccak256("kind");
  bytes32 constant SPEND = keccak256("the spend credential");
  uint256 a;
  bytes32 batchFact;
  address constant POSTER = address(0xb0b);

  /// A header of the length the hub takes: a cell for each of the program stack's coordinates, and the value.
  bytes headerBytes;

  function header () internal view returns (bytes memory) {
    return headerBytes;
  }

  /// A real aggregate's first 128 bytes: a shape inside the caps (`Caps`), which an upload's first block must hold.
  function shaped (bytes memory _b) internal view returns (bytes memory _out) {
    bytes memory _real = vm.readFileBinary("../artifacts/posted/aggregates/aggregate-1.proof");
    _out = bytes.concat(_b);
    if (_out.length < 128) {
      _out = bytes.concat(_out, new bytes(128 - _out.length));
    }
    for (uint256 k = 0; k < 128; ++k) {
      _out[k] = _real[k];
    }
  }

  function setUp () public {
    hub = new HubHarness(
      Verifier(address(new Believer())),
      Program({ iv: 0, logBytecode: 19, root: 0, logInvRate: 0 })
    );
    uploads = hub.uploads();
    batchFact = hub.BATCH_FACT();
    bytes32[] memory _programs = new bytes32[](1);
    _programs[0] = SPEND;
    a = hub.createWithPrograms(KIND, 0, "a", _programs);
    headerBytes = new bytes(16 * (hub.logBytecode() + 5));
    headerBytes[0] = 0x68;
  }

  /// Post a batch of `n` entries for machine `a` under `nonce`, over the aggregate bytes `agg`.
  function post (uint256 _nonce, uint256 n, bytes memory _agg) internal returns (bytes32 _batch) {
    return postOrdered(_nonce, n, _agg, _nonce, false);
  }

  /// `post`, the entries those of upload `seed`, in reverse order if `reversed`.
  function postOrdered (uint256 _nonce, uint256 n, bytes memory _agg, uint256 _seed, bool _reversed) internal returns (bytes32 _batch) {
    bytes32[] memory _words = new bytes32[](n);
    vm.startPrank(POSTER);
    for (uint256 i = 0; i < n; ++i) {
      uint256 k = _reversed ? n - 1 - i : i;
      bytes memory _payload = abi.encode("payload", _seed, k);
      bytes memory _outputs = abi.encodePacked(
        keccak256(_payload), block.chainid, uint256(uint160(address(hub))), a, uint256(1000), uint256(1),
        keccak256(abi.encode("tag", _seed, k))
      );
      uploads.appendEntry(_nonce, a, 1, SPEND, _outputs, _payload);
      _words[i] = Posted.messageWord(a, 1, SPEND, keccak256(_outputs));
    }
    uploads.append(_nonce, shaped(_agg));
    uploads.close(_nonce);
    _batch = hub.postMessages(_nonce, header(), _words);
    vm.stopPrank();
  }

  function one (bytes1 _b) internal pure returns (bytes memory _s) {
    _s = new bytes(1);
    _s[0] = _b;
  }

  /// Settle a tree of the batch facts of `batches` alone.
  function accept (bytes32[] memory _batches) internal {
    Fact[] memory _facts = new Fact[](_batches.length);
    bytes memory _shape = new bytes(_batches.length + (_batches.length > 1 ? 1 : 0));
    for (uint256 k = 0; k < _batches.length; ++k) {
      _facts[k] = Fact({ program: batchFact, fact: _batches[k] });
      _shape[k] = bytes1(uint8(1));
    }
    if (_batches.length > 1) {
      _shape[_batches.length] = bytes1(uint8(2 + _batches.length - 1));
    }
    hub.settleTree(new Move[](0), _facts, _shape, new uint256[](0), 0);
  }

  function list1 (bytes32 _x) internal pure returns (bytes32[] memory _l) {
    _l = new bytes32[](1);
    _l[0] = _x;
  }

  /// The step that folds `a`'s queue to `position`, its verdicts `verdicts` in order.
  function fold (uint256 _position, bytes32[] memory _batches, uint8[] memory _verdicts) internal view returns (Move memory) {
    bytes32 _acc = 0;
    for (uint256 q = 0; q < _position; ++q) {
      (bytes32 _commitment, ) = hub.queue(a, q);
      _acc = Codec.hash(_acc, _commitment);
    }
    bytes32 _vacc = 0;
    for (uint256 k = 0; k < _batches.length; ++k) {
      _vacc = Posted.verdictStep(_vacc, _batches[k], _verdicts[k]);
    }
    bytes32 _inbox = _batches.length == 0 ? _acc : Posted.inbox(_acc, _vacc);
    return Move({
      machine: a, before: 0, afterwards: keccak256(abi.encode("after", _position)), consumed: _inbox,
      queue: _position, batched: false
    });
  }

  function settle (Move memory _step) internal {
    Move[] memory _steps = new Move[](1);
    _steps[0] = _step;
    hub.settleTree(_steps, new Fact[](0), one(0x00), new uint256[](0), 0);
  }

  function verdicts1 (uint8 _v) internal pure returns (uint8[] memory _l) {
    _l = new uint8[](1);
    _l[0] = _v;
  }

  function test_a_settlement_stating_the_batch_fact_accepts_the_batch () public {
    bytes32 _batch = post(1, 2, "an aggregate");
    Move memory _step = fold(1, list1(_batch), verdicts1(1));
    // No verdict yet: the step waits, never reverts.
    assertEq(hub.hindrance(_step), 6);
    vm.expectEmit(address(hub));
    emit Hub.Verdict(_batch, 1);
    accept(list1(_batch));
    assertEq(hub.verdicts(_batch), hub.ACCEPTED());
    // A step whose inbox word says rejected does not match; the accepted one applies.
    assertEq(hub.hindrance(fold(1, list1(_batch), verdicts1(2))), 2);
    settle(_step);
    (bytes32 _commitment, ) = hub.queue(a, 0);
    (, , bytes32 _inbox, , uint256 _taken) = hub.machines(a);
    assertEq(_inbox, Codec.hash(0, _commitment), "the hub keeps the accumulator alone");
    assertEq(_taken, 1);
  }

  function test_a_rejected_batch_is_folded_as_rejected_and_never_accepted () public {
    bytes32 _batch = post(1, 1, "an aggregate");
    hub.stubJudge(_batch, 2);
    assertEq(hub.hindrance(fold(1, list1(_batch), verdicts1(1))), 2);
    vm.expectRevert(Contrary.selector);
    accept(list1(_batch));
    settle(fold(1, list1(_batch), verdicts1(2)));
  }

  function test_the_first_verdict_stands () public {
    bytes32 _batch = post(1, 1, "an aggregate");
    accept(list1(_batch));
    accept(list1(_batch));
    uint8 _rejected = hub.REJECTED();
    vm.expectRevert(Contrary.selector);
    hub.stubJudge(_batch, _rejected);
  }

  function test_a_fact_of_no_posted_batch_is_refused () public {
    vm.expectRevert(UnknownBatch.selector);
    accept(list1(keccak256("no batch")));
  }

  function test_a_reused_aggregate_is_another_batch_with_another_fact () public {
    bytes32 _first = post(1, 1, "the same aggregate");
    bytes32 _second = post(2, 1, "the same aggregate");
    assertTrue(_first != _second);
    assertTrue(hub.batchFacts(_first) != hub.batchFacts(_second));
    accept(list1(_first));
    assertEq(hub.verdicts(_second), 0, "accepting one batch says nothing of the other");
  }

  function test_the_verdicts_chain_in_order_and_a_step_crosses_at_most_the_cap () public {
    uint256 _cap = hub.MAX_STEP_BATCHES();
    bytes32[] memory _batches = new bytes32[](_cap + 1);
    uint8[] memory _verdicts = new uint8[](_cap + 1);
    for (uint256 k = 0; k <= _cap; ++k) {
      _batches[k] = post(k + 1, 1, abi.encode("aggregate", k));
      _verdicts[k] = 1;
    }
    for (uint256 k = 0; k <= _cap; ++k) {
      accept(list1(_batches[k]));
    }
    assertEq(hub.hindrance(fold(_cap + 1, _batches, _verdicts)), 7, "past the cap");
    // Two batches' verdicts swapped in the chain do not match.
    bytes32[] memory _swapped = new bytes32[](2);
    (_swapped[0], _swapped[1]) = (_batches[1], _batches[0]);
    uint8[] memory _two = new uint8[](2);
    (_two[0], _two[1]) = (1, 1);
    assertEq(hub.hindrance(fold(2, _swapped, _two)), 2);
    bytes32[] memory _upTo = new bytes32[](_cap);
    uint8[] memory _upToV = new uint8[](_cap);
    for (uint256 k = 0; k < _cap; ++k) {
      (_upTo[k], _upToV[k]) = (_batches[k], 1);
    }
    uint256 _gas = gasleft();
    settle(fold(_cap, _upTo, _upToV));
    emit log_named_uint("a step crossing MAX_STEP_BATCHES batches, gas", _gas - gasleft());
  }

  function test_a_batch_fact_applies_through_a_landed_part () public {
    bytes32 _first = post(1, 1, "one aggregate");
    bytes32 _second = post(2, 1, "another");
    Fact[] memory _facts = new Fact[](2);
    _facts[0] = Fact({ program: batchFact, fact: _first });
    _facts[1] = Fact({ program: batchFact, fact: _second });
    bytes memory _shape = new bytes(3);
    (_shape[0], _shape[1], _shape[2]) = (bytes1(uint8(1)), bytes1(uint8(1)), bytes1(uint8(3)));
    bytes32 _top = hub.tree(new Move[](0), _facts, _shape);
    hub.land(_top, new uint256[](0), 0);
    // The second leaf alone, placed at 1 of the top list.
    Fact[] memory _part = new Fact[](1);
    _part[0] = _facts[1];
    Level[] memory _levels = new Level[](1);
    bytes32[] memory _words = new bytes32[](2);
    _words[0] = hub.batchFacts(_first);
    _levels[0] = Level({ words: _words, place: 1 });
    hub.applyPart(_top, new Move[](0), _part, one(0x01), _levels);
    assertEq(hub.verdicts(_second), 1);
    assertEq(hub.verdicts(_first), 0, "only the part's batch");
  }

  function test_the_verdict_chain_runs_on_across_steps () public {
    bytes32 _first = post(1, 1, "one aggregate");
    bytes32 _second = post(2, 1, "another");
    bytes32[] memory _both = new bytes32[](2);
    (_both[0], _both[1]) = (_first, _second);
    accept(_both);
    settle(fold(1, list1(_first), verdicts1(1)));
    assertEq(hub.vaccs(a), Posted.verdictStep(0, _first, 1));
    // The second step's inbox word chains on from the first step's verdicts, not from zero.
    (bytes32 _c0, ) = hub.queue(a, 0);
    (bytes32 _c1, ) = hub.queue(a, 1);
    bytes32 _acc = Codec.hash(Codec.hash(0, _c0), _c1);
    bytes32 _vacc = Posted.verdictStep(Posted.verdictStep(0, _first, 1), _second, 1);
    Move memory _fresh = Move({
      machine: a, before: keccak256(abi.encode("after", uint256(1))), afterwards: keccak256("two"),
      consumed: Posted.inbox(_acc, Posted.verdictStep(0, _second, 1)), queue: 2, batched: false
    });
    assertEq(hub.hindrance(_fresh), 2, "a chain restarted at the step does not match");
    _fresh.consumed = Posted.inbox(_acc, _vacc);
    settle(_fresh);
    assertEq(hub.vaccs(a), _vacc);
  }

  function test_a_run_staged_past_a_batch_settles_under_its_inbox_word () public {
    bytes32 _first = post(1, 1, "one aggregate");
    accept(list1(_first));
    settle(fold(1, list1(_first), verdicts1(1)));
    bytes32 _vacc = hub.vaccs(a);
    (, , bytes32 _inbox, , uint256 _taken) = hub.machines(a);
    // A witnessed message staged from where the machine stands: the run reaches a raw accumulator, and the step names
    // its inbox word, as the node's claim does.
    Entry[] memory _run = new Entry[](1);
    _run[0] = Entry({ kind: hub.WITNESSED(), first: "a private message", second: "" });
    (bytes32 _reached, uint256 _q, bool _batched) = hub.stage(a, _inbox, _taken, _inbox, _taken, false, _run);
    assertTrue(_batched);
    Move memory _step = Move({
      machine: a, before: keccak256(abi.encode("after", uint256(1))), afterwards: keccak256("staged"),
      consumed: _reached, queue: _q, batched: true
    });
    assertEq(hub.hindrance(_step), 2, "past a batch, the accumulator alone names no staged run");
    _step.consumed = Posted.inbox(_reached, _vacc);
    assertEq(hub.hindrance(_step), 0);
    settle(_step);
    (, bytes32 _configuration, bytes32 _now, , ) = hub.machines(a);
    assertEq(_configuration, keccak256("staged"));
    assertEq(_now, _reached, "the machine's inbox is the accumulator, the verdict chain kept beside it");
    assertEq(hub.vaccs(a), _vacc);
  }

  /**
    A staged run crosses no marker: a batch's marker is taken only by a walk of
    the queue, which folds the batch's verdict the hub holds. Were a marker
    staged, a prover could claim any verdict in its leaf and key the run under
    the chain that claim gives (`stageUnder`), and a batch no one judged would
    apply its entries. So `stage` refuses a marker wherever it stands.
  */
  function test_a_staged_run_takes_no_marker () public {
    bytes32 _first = post(1, 1, "one aggregate");
    accept(list1(_first));
    settle(fold(1, list1(_first), verdicts1(1)));
    bytes32 _vacc = hub.vaccs(a);
    // A second batch, which no one judges: its marker waits in the queue.
    bytes32 _junk = post(2, 1, "junk");
    (, , bytes32 _inbox, , uint256 _taken) = hub.machines(a);
    Entry[] memory _run = new Entry[](2);
    _run[0] = Entry({ kind: hub.QUEUED(), first: "", second: "" });
    _run[1] = Entry({ kind: hub.WITNESSED(), first: "a private message", second: "" });
    vm.expectRevert(LateFact.selector);
    hub.stage(a, _inbox, _taken, _inbox, _taken, false, _run);
    // The marker alone, too.
    Entry[] memory _marker = new Entry[](1);
    _marker[0] = Entry({ kind: hub.QUEUED(), first: "", second: "" });
    vm.expectRevert(LateFact.selector);
    hub.stage(a, _inbox, _taken, _inbox, _taken, false, _marker);
    assertEq(hub.verdicts(_junk), 0);
    assertEq(hub.vaccs(a), _vacc);
  }

  function test_swapped_entries_make_another_batch_with_another_word () public {
    bytes32 _first = postOrdered(1, 2, "the aggregate", 1, false);
    bytes32 _swapped = postOrdered(2, 2, "the aggregate", 1, true);
    assertTrue(_first != _swapped);
    assertTrue(hub.batchFacts(_first) != hub.batchFacts(_swapped));
    // The aggregate word is over the entries in posted order, so a batch node over the first aggregate states a word
    // the swapped batch's fact does not hold.
    (bytes32 _w0, bytes32 _w1) = (wordOf(1, 0), wordOf(1, 1));
    bytes32[] memory _in = new bytes32[](2);
    (_in[0], _in[1]) = (_w0, _w1);
    bytes32[] memory _out = new bytes32[](2);
    (_out[0], _out[1]) = (_w1, _w0);
    assertTrue(hub.batchWord(_in) != hub.batchWord(_out));
  }

  function wordOf (uint256 _seed, uint256 k) internal view returns (bytes32) {
    bytes memory _payload = abi.encode("payload", _seed, k);
    bytes memory _outputs = abi.encodePacked(
      keccak256(_payload), block.chainid, uint256(uint160(address(hub))), a, uint256(1000), uint256(1),
      keccak256(abi.encode("tag", _seed, k))
    );
    return Posted.messageWord(a, 1, SPEND, keccak256(_outputs));
  }
}
