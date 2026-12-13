// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import {
  Hub, Entry, Fact, Route, Step as Move, PostedEntry, NotAccepted,
  UnknownMachine, UnknownUpload, BatchSize, NothingSettled
} from "../src/hub/Hub.sol";
import {
  Uploads, UploadClosed, EmptyUpload, UploadTooLong
} from "../src/hub/Uploads.sol";
import { Codec } from "../src/machine/Codec.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test, Vm } from "forge-std/Test.sol";

/// Finds every verification finished: the hub's own rules, with no proof.
contract Believer {
  function verifiedCommitted (
    bytes32,
    bytes32,
    bytes32,
    bytes32
  ) external pure returns (bool) {
    return true;
  }
}

/**
  Step 2 of `docs/posted-batches.md`, with every root believed: an aggregate
  uploaded in parts under a fingerprint no cut changes, a batch posted over it
  whose entries take their queue places at once, and a step that folds them only
  in a call that states their facts, as a landing does by taking the posted
  aggregate as a child of its root.
*/
contract PostedTest is Test {

  Hub hub;
  Uploads uploads;
  bytes32 constant KIND = keccak256("kind");
  bytes32 constant GENESIS = keccak256("genesis");
  bytes32 constant PROGRAM = keccak256("the shielded fact program");
  uint256 takes;
  uint256 plain;
  address constant POSTER = address(0xb0b);

  function setUp () public {
    hub = new Hub(
      Verifier(address(new Believer())),
      Program({ iv: 0, logBytecode: 0, root: 0, logInvRate: 0 })
    );
    uploads = hub.uploads();
    takes = hub.create(KIND, GENESIS, "takes facts", PROGRAM);
    plain = hub.create(KIND, GENESIS, "plain", bytes32(0));
  }

  function bytesOf (uint256 _n, uint8 _seed) internal pure returns (bytes memory _b) {
    _b = new bytes(_n);
    for (uint256 k = 0; k < _n; ++k) {
      _b[k] = bytes1(uint8(uint256(keccak256(abi.encode(_seed, k / 32))) >> (8 * (k % 32))));
    }
  }

  function slice (bytes memory _b, uint256 _from, uint256 _to) internal pure returns (bytes memory _s) {
    _s = new bytes(_to - _from);
    for (uint256 k = _from; k < _to; ++k) {
      _s[k - _from] = _b[k];
    }
  }

  /// Upload `proof` as `poster` under `nonce`, cut after each of `cuts`, and close it.
  function upload (address _poster, uint256 _nonce, bytes memory _proof, uint256[] memory _cuts) internal {
    uint256 _at = 0;
    vm.startPrank(_poster);
    for (uint256 k = 0; k <= _cuts.length; ++k) {
      uint256 _to = k < _cuts.length ? _cuts[k] : _proof.length;
      uploads.append(_nonce, slice(_proof, _at, _to));
      _at = _to;
    }
    uploads.close(_nonce);
    vm.stopPrank();
  }

  function cuts1 (uint256 _a) internal pure returns (uint256[] memory _c) {
    _c = new uint256[](1);
    _c[0] = _a;
  }

  /// The fingerprint computed off chain, as the replica computes it.
  function expected (bytes memory _proof) internal view returns (bytes32) {
    bytes32 _chain = 0;
    for (uint256 at = 0; at < _proof.length; at += 4096) {
      uint256 _end = at + 4096 < _proof.length ? at + 4096 : _proof.length;
      _chain = keccak256(abi.encode(_chain, keccak256(slice(_proof, at, _end))));
    }
    return uploads.fingerprint(_chain, _proof.length);
  }

  function test_the_fingerprint_is_the_bytes_not_the_cut () public {
    bytes memory _proof = bytesOf(3 * 4096 + 1000, 1);
    upload(POSTER, 1, _proof, new uint256[](0));
    uint256[] memory _cuts = new uint256[](2);
    (_cuts[0], _cuts[1]) = (4096, 3 * 4096);
    upload(POSTER, 2, _proof, _cuts);
    (bytes32 _one, uint256 _l1) = uploads.closed(uploads.id(POSTER, 1));
    (bytes32 _two, uint256 _l2) = uploads.closed(uploads.id(POSTER, 2));
    assertEq(_one, _two);
    assertEq(_one, expected(_proof));
    assertEq(_l1, _proof.length);
    assertEq(_l2, _proof.length);
    (bytes32 _open, ) = uploads.closed(uploads.id(POSTER, 3));
    assertEq(_open, bytes32(0));
  }

  function test_an_upload_takes_whole_blocks_then_one_short_one () public {
    vm.startPrank(POSTER);
    uploads.append(1, bytesOf(100, 2));
    vm.expectRevert(UploadClosed.selector);
    uploads.append(1, bytesOf(100, 2));
    vm.expectRevert(EmptyUpload.selector);
    uploads.append(2, "");
    vm.expectRevert(EmptyUpload.selector);
    uploads.close(3);
    uploads.close(1);
    vm.expectRevert(UploadClosed.selector);
    uploads.close(1);
    vm.expectRevert(UploadTooLong.selector);
    uploads.append(4, bytesOf(512 * 1024 + 1, 3));
    vm.stopPrank();
    // Another account's append is to another upload.
    vm.prank(address(0xa11ce));
    uploads.append(1, bytesOf(4096, 4));
    (bytes32 _theirs, ) = uploads.closed(uploads.id(address(0xa11ce), 1));
    assertEq(_theirs, bytes32(0));
  }

  function entries (uint256 _n, uint256 _machine) internal pure returns (PostedEntry[] memory _e) {
    _e = new PostedEntry[](_n);
    for (uint256 k = 0; k < _n; ++k) {
      _e[k] = PostedEntry({
        machine: _machine, program: PROGRAM, fact: keccak256(abi.encode("fact", k)),
        first: abi.encodePacked("payment ", k)
      });
    }
  }

  function post (uint256 _nonce, PostedEntry[] memory _e) internal returns (bytes32) {
    upload(POSTER, _nonce, bytesOf(5000, uint8(_nonce)), new uint256[](0));
    vm.prank(POSTER);
    return hub.postBatch(_nonce, _e);
  }

  function messages (uint256 _machine) internal view returns (uint256 _m) {
    (, , , _m, ) = hub.machines(_machine);
  }

  function config (uint256 _machine) internal view returns (bytes32 _c) {
    (, _c, , , ) = hub.machines(_machine);
  }

  function test_a_batch_takes_its_queue_places_at_once () public {
    PostedEntry[] memory _e = entries(3, takes);
    vm.recordLogs();
    bytes32 _batch = post(1, _e);
    assertEq(messages(takes), 3);
    bytes32[] memory _words = new bytes32[](3);
    for (uint256 k = 0; k < 3; ++k) {
      _words[k] = hub.factWord(PROGRAM, _e[k].fact);
      (bytes32 _commitment, uint64 _time) = hub.queue(takes, k);
      assertEq(_commitment, hub.factEntry(_e[k].first, _words[k]));
      assertEq(_time, 0);
      assertEq(hub.pending(takes, k), _words[k]);
    }
    assertEq(hub.routed(takes), 3);
    assertEq(hub.batchWord(_words), hub.list(_words));
    assertEq(hub.batchOf(uploads.id(POSTER, 1)), _batch);
    Vm.Log[] memory _logs = vm.getRecordedLogs();
    Vm.Log memory _last = _logs[_logs.length - 1];
    assertEq(_last.topics[0], Hub.Batch.selector);
    assertEq(_last.topics[1], _batch);
    // One batch per upload; an upload not closed holds none.
    vm.prank(POSTER);
    vm.expectRevert(UnknownUpload.selector);
    hub.postBatch(1, _e);
    vm.prank(POSTER);
    vm.expectRevert(UnknownUpload.selector);
    hub.postBatch(9, _e);
  }

  function test_a_batch_is_only_for_machines_that_take_its_facts () public {
    upload(POSTER, 1, bytesOf(10, 1), new uint256[](0));
    vm.startPrank(POSTER);
    vm.expectRevert(NotAccepted.selector);
    hub.postBatch(1, entries(1, plain));
    vm.expectRevert(UnknownMachine.selector);
    hub.postBatch(1, entries(1, 7));
    vm.expectRevert(BatchSize.selector);
    hub.postBatch(1, entries(0, takes));
    vm.expectRevert(BatchSize.selector);
    hub.postBatch(1, entries(257, takes));
    vm.stopPrank();
  }

  function test_the_batch_word_is_the_canonical_list_tree () public view {
    bytes32[] memory _words = new bytes32[](17);
    for (uint256 k = 0; k < 17; ++k) {
      _words[k] = keccak256(abi.encode(k));
    }
    bytes32[] memory _first = new bytes32[](16);
    for (uint256 k = 0; k < 16; ++k) {
      _first[k] = _words[k];
    }
    bytes32[] memory _second = new bytes32[](1);
    _second[0] = _words[16];
    bytes32[] memory _top = new bytes32[](2);
    (_top[0], _top[1]) = (hub.list(_first), hub.list(_second));
    assertEq(hub.batchWord(_words), hub.list(_top));
  }

  function fold (uint256 _n) internal view returns (Move memory) {
    bytes32 _at = 0;
    for (uint256 k = 0; k < _n; ++k) {
      (bytes32 _c, ) = hub.queue(takes, k);
      _at = Codec.hash(_at, _c);
    }
    return Move({
      machine: takes, before: GENESIS, afterwards: keccak256("after"),
      consumed: _at, queue: _n, batched: false
    });
  }

  function facts (PostedEntry[] memory _e) internal pure returns (Fact[] memory _f) {
    _f = new Fact[](_e.length);
    for (uint256 k = 0; k < _e.length; ++k) {
      _f[k] = Fact({ program: _e[k].program, fact: _e[k].fact });
    }
  }

  /// A root over the posted aggregate and one step: the batch's facts in a list, then the step, in a list of two.
  function rootShape (uint256 _facts) internal pure returns (bytes memory _s) {
    _s = new bytes(_facts + 3);
    for (uint256 k = 0; k < _facts; ++k) {
      _s[k] = bytes1(uint8(1));
    }
    _s[_facts] = bytes1(uint8(2 + _facts - 1));
    _s[_facts + 1] = bytes1(uint8(0));
    _s[_facts + 2] = bytes1(uint8(3));
  }

  function test_a_fold_of_posted_entries_needs_their_facts_stated () public {
    PostedEntry[] memory _e = entries(3, takes);
    post(1, _e);
    Move[] memory _steps = new Move[](1);
    _steps[0] = fold(3);
    // Alone, the fold is skipped: its facts are not stated, so nothing settles.
    bytes memory _alone = new bytes(1);
    vm.expectRevert(NothingSettled.selector);
    hub.settleTree(_steps, new Fact[](0), _alone, new uint256[](0), 0, new Route[](0), new bytes32[][](0));
    assertEq(hub.hindrance(_steps[0], new bytes32[](0)), 5);
    // With the posted aggregate as a child of the root, its facts are stated first and the fold applies.
    hub.settleTree(_steps, facts(_e), rootShape(3), new uint256[](0), 0, new Route[](0), new bytes32[][](0));
    assertEq(config(takes), keccak256("after"));
  }

  function test_a_fold_short_of_the_batch_needs_only_its_own_facts () public {
    PostedEntry[] memory _e = entries(3, takes);
    post(1, _e);
    // Two of the facts stated by earlier settlements, each a set of its own, and recorded.
    bytes memory _one = new bytes(1);
    _one[0] = bytes1(uint8(1));
    for (uint256 k = 0; k < 2; ++k) {
      Fact[] memory _f = new Fact[](1);
      _f[0] = Fact({ program: _e[k].program, fact: _e[k].fact });
      hub.settleTree(new Move[](0), _f, _one, new uint256[](0), 0, new Route[](0), new bytes32[][](0));
      hub.record(_e[k].program, _e[k].fact, hub.factWord(PROGRAM, _e[k].fact), 0, new bytes32[](0));
    }
    assertEq(hub.hindrance(fold(2), new bytes32[](0)), 0);
    assertEq(hub.hindrance(fold(3), new bytes32[](0)), 5);
  }

  function test_a_staged_run_over_a_posted_entry_needs_its_fact () public {
    PostedEntry[] memory _e = entries(1, takes);
    post(1, _e);
    Entry[] memory _run = new Entry[](2);
    _run[0] = Entry({ kind: hub.QUEUED(), first: "", second: "" });
    _run[1] = Entry({ kind: hub.WHOLE(), first: "a", second: "b" });
    (bytes32 _reached, uint256 _q, bool _batched) = hub.stage(takes, 0, 0, 0, 0, false, _run);
    bytes32 _key = hub.runKey(takes, 0, 0, _reached, _q, _batched);
    assertEq(hub.needs(_key), Codec.hash(bytes32(0), hub.factWord(PROGRAM, _e[0].fact)));
  }
}
