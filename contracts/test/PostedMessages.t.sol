// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub, UnknownUpload, BadShape } from "../src/hub/Hub.sol";
import {
  Uploads, UploadClosed, EmptyUpload, WrongProgram, WrongOutputs,
  TooManyEntries, NotHub
} from "../src/hub/Uploads.sol";
import { Posted } from "../src/hub/Posted.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test, Vm } from "forge-std/Test.sol";

/**
  Step 4 of `docs/posted-batches.md`: entries appended beside an aggregate's
  bytes, checked at append against the machine's fixed program for their kind
  and their outputs' domain; a batch closed over them whose aggregate word the
  hub computes from the poster's resupplied words, equal to the canonical
  tree's for 1, 16 and 64 entries; and one marker per machine.
*/
contract PostedMessagesTest is Test {

  Hub hub;
  Uploads uploads;
  bytes32 constant KIND = keccak256("kind");
  bytes32 constant SPEND = keccak256("the spend credential");
  bytes32 constant REVEAL = keccak256("the reveal credential");
  uint256 a;
  uint256 b;
  address constant POSTER = address(0xb0b);

  /// A header of the length the hub takes: a 24-byte word for each of the program stack's coordinates and the value.
  bytes headerBytes;

  /// The bytes a header of `_words` claim words takes: 24 a word, then zeros to a whole 16-byte cell.
  function headerLength (uint256 _words) internal pure returns (uint256) {
    return (24 * _words + 15) / 16 * 16;
  }

  function header () internal view returns (bytes memory) {
    return headerBytes;
  }

  /// A real aggregate's first 192 bytes: a shape inside the caps (`Caps`), which an upload's first block must hold.
  function shaped (bytes memory _b) internal view returns (bytes memory _out) {
    bytes memory _real = vm.readFileBinary("../artifacts/posted/aggregates/aggregate-1.proof");
    _out = bytes.concat(_b);
    if (_out.length < 192) {
      _out = bytes.concat(_out, new bytes(192 - _out.length));
    }
    for (uint256 k = 0; k < 192; ++k) {
      _out[k] = _real[k];
    }
  }

  function setUp () public {
    hub = new Hub(
      Verifier(address(0)),
      Program({ iv: 0, logBytecode: 19, root: 0, logInvRate: 0 })
    );
    uploads = hub.uploads();
    bytes32[] memory _programs = new bytes32[](2);
    (_programs[0], _programs[1]) = (SPEND, REVEAL);
    a = hub.createWithPrograms(KIND, 0, "a", _programs);
    b = hub.createWithPrograms(KIND, 0, "b", _programs);
    headerBytes = new bytes(headerLength(hub.logBytecode() + 5));
    headerBytes[0] = 0x68;
  }

  struct E {
    uint256 machine;
    uint256 kind;
    bytes32 pid;
    bytes outputs;
    bytes payload;
  }

  function outputs (uint256 _machine, bytes memory _payload, uint256 _k) internal view returns (bytes memory) {
    return abi.encodePacked(
      keccak256(_payload), block.chainid, uint256(uint160(address(hub))), _machine, uint256(1),
      keccak256(abi.encode("tag", _k))
    );
  }

  function entry (uint256 _machine, uint256 _k) internal view returns (E memory _e) {
    _e.machine = _machine;
    _e.kind = 1;
    _e.pid = SPEND;
    _e.payload = abi.encode("payload", _k);
    _e.outputs = outputs(_machine, _e.payload, _k);
  }

  function word (E memory _e) internal pure returns (bytes32) {
    return Posted.messageWord(_e.machine, _e.kind, _e.pid, keccak256(_e.outputs));
  }

  function put (uint256 _nonce, E memory _e) internal {
    vm.prank(POSTER);
    uploads.appendEntry(_nonce, _e.machine, _e.kind, _e.pid, _e.outputs, _e.payload);
  }

  function bytesClose (uint256 _nonce) internal {
    vm.startPrank(POSTER);
    uploads.append(_nonce, shaped(abi.encode("an aggregate's bytes")));
    uploads.close(_nonce);
    vm.stopPrank();
  }

  /// Post `n` entries alternating between the two machines; return the words and the batch.
  function batch (uint256 _nonce, uint256 n) internal returns (bytes32[] memory _words, bytes32 _batch) {
    _words = new bytes32[](n);
    for (uint256 k = 0; k < n; ++k) {
      E memory _e = entry(k % 2 == 0 ? a : b, k);
      put(_nonce, _e);
      _words[k] = word(_e);
    }
    bytesClose(_nonce);
    vm.recordLogs();
    vm.prank(POSTER);
    _batch = hub.postMessages(_nonce, header(), _words);
  }

  /// The `Messages` log's word and entries hash of the batch posted last.
  function posted () internal returns (bytes32 _word, bytes32 _entries) {
    Vm.Log[] memory _logs = vm.getRecordedLogs();
    for (uint256 k = 0; k < _logs.length; ++k) {
      if (_logs[k].topics[0] == Hub.Messages.selector) {
        (, , , , _word, _entries, ) =
          abi.decode(_logs[k].data, (bytes32, bytes32, uint256, bytes32, bytes32, bytes32, uint256));
      }
    }
  }

  function test_entries_appended_in_one_call_are_the_entries_appended_one_by_one () public {
    uint256 n = 5;
    bytes32[] memory _words = new bytes32[](n);
    Uploads.EntryIn[] memory _all = new Uploads.EntryIn[](n);
    for (uint256 k = 0; k < n; ++k) {
      E memory _e = entry(k % 2 == 0 ? a : b, k);
      put(1, _e);
      _all[k] = Uploads.EntryIn(_e.machine, _e.kind, _e.pid, _e.outputs, _e.payload);
      _words[k] = word(_e);
    }
    bytesClose(1);
    vm.recordLogs();
    vm.prank(POSTER);
    hub.postMessages(1, header(), _words);
    (bytes32 _oneByOne, bytes32 _entriesOneByOne) = posted();
    vm.prank(POSTER);
    uploads.appendEntries(2, _all);
    bytesClose(2);
    vm.recordLogs();
    vm.prank(POSTER);
    hub.postMessages(2, header(), _words);
    (bytes32 _together, bytes32 _entriesTogether) = posted();
    assertEq(_together, _oneByOne, "the same word");
    assertEq(_entriesTogether, _entriesOneByOne, "the same entries");
    // An entry it refuses refuses the call, as `appendEntry` would.
    _all[3].outputs = outputs(a, abi.encode("another payload"), 3);
    vm.prank(POSTER);
    vm.expectRevert(WrongOutputs.selector);
    uploads.appendEntries(3, _all);
  }

  function test_the_hubs_word_is_the_aggregates_for_1_16_and_64 () public {
    uint256[3] memory _sizes = [uint256(1), 16, 64];
    for (uint256 s = 0; s < 3; ++s) {
      (bytes32[] memory _words, bytes32 _batch) = batch(s + 1, _sizes[s]);
      Vm.Log[] memory _logs = vm.getRecordedLogs();
      bytes32 _word;
      bytes32 _entries;
      for (uint256 k = 0; k < _logs.length; ++k) {
        if (_logs[k].topics[0] == Hub.Messages.selector) {
          (, , , , _word, _entries, ) =
            abi.decode(_logs[k].data, (bytes32, bytes32, uint256, bytes32, bytes32, bytes32, uint256));
        }
      }
      assertEq(_word, Posted.aggregateWord(_words), "the hub's word is the canonical tree's");
      bytes32 _upload = uploads.id(POSTER, s + 1);
      (bytes32 _fingerprint, ) = uploads.closed(_upload);
      assertEq(_batch, Posted.batchId(_upload, _fingerprint, keccak256(header()), _word, _entries));
      assertEq(hub.batchFacts(_batch), Posted.batchFact(_batch, _fingerprint, keccak256(header()), _word));
    }
  }

  function test_each_machine_gets_one_marker_over_its_entries () public {
    (uint256 _beforeA, , , , ) = (0, 0, 0, 0, 0);
    (, , , uint256 _messagesA, ) = hub.machines(a);
    (, , , uint256 _messagesB, ) = hub.machines(b);
    (, bytes32 _batch) = batch(7, 5);
    (, , , uint256 _afterA, ) = hub.machines(a);
    (, , , uint256 _afterB, ) = hub.machines(b);
    assertEq(_afterA, _messagesA + 1 + _beforeA);
    assertEq(_afterB, _messagesB + 1);
    // Machine a's running hash over entries 0, 2 and 4.
    bytes32 _e = 0;
    for (uint256 k = 0; k < 5; k += 2) {
      E memory _x = entry(a, k);
      _e = Posted.entriesStep(_e, Posted.entryHash(_x.machine, _x.kind, _x.pid, _x.outputs, _x.payload));
    }
    (bytes32 _marker, ) = hub.queue(a, _messagesA);
    assertEq(_marker, Posted.marker(_batch, _e));
  }

  function test_append_checks_the_program_and_the_outputs () public {
    E memory _e = entry(a, 0);
    _e.pid = REVEAL;
    vm.expectRevert(WrongProgram.selector);
    put(1, _e);
    _e = entry(a, 0);
    _e.kind = 3;
    vm.expectRevert(WrongProgram.selector);
    put(1, _e);
    _e = entry(5, 0);
    vm.expectRevert(WrongProgram.selector);
    put(1, _e);
    // Outputs for machine b, on an entry for a.
    _e = entry(a, 0);
    _e.outputs = outputs(b, _e.payload, 0);
    vm.expectRevert(WrongOutputs.selector);
    put(1, _e);
    // A payload its outputs do not sign.
    _e = entry(a, 0);
    _e.payload = "another";
    vm.expectRevert(WrongOutputs.selector);
    put(1, _e);
    // Another chain, another hub, outputs that do not read.
    _e = entry(a, 0);
    vm.chainId(7);
    vm.expectRevert(WrongOutputs.selector);
    put(1, _e);
    vm.chainId(31337);
    _e = entry(a, 0);
    bytes memory _o = _e.outputs;
    assembly { mstore(add(_o, 96), 0xdead) }
    vm.expectRevert(WrongOutputs.selector);
    put(1, _e);
    _e = entry(a, 0);
    _e.outputs = abi.encodePacked(_e.outputs, bytes1(0));
    vm.expectRevert(WrongOutputs.selector);
    put(1, _e);
    // The well-formed entry, and the second kind under its own program.
    put(1, entry(a, 0));
    _e = entry(a, 1);
    (_e.kind, _e.pid) = (2, REVEAL);
    put(1, _e);
  }

  function test_closing_takes_the_upload_words_and_closes_once () public {
    E memory _e = entry(a, 0);
    put(1, _e);
    bytes32[] memory _words = new bytes32[](1);
    _words[0] = word(_e);
    // The proof's bytes not closed yet.
    vm.prank(POSTER);
    vm.expectRevert(UploadClosed.selector);
    hub.postMessages(1, header(), _words);
    bytesClose(1);
    // No entry appends after the close.
    vm.expectRevert(UploadClosed.selector);
    put(1, entry(a, 1));
    // Wrong words, too many words.
    bytes32[] memory _wrong = new bytes32[](1);
    _wrong[0] = keccak256("another");
    vm.prank(POSTER);
    vm.expectRevert(BadShape.selector);
    hub.postMessages(1, header(), _wrong);
    bytes32[] memory _two = new bytes32[](2);
    vm.prank(POSTER);
    vm.expectRevert(BadShape.selector);
    hub.postMessages(1, header(), _two);
    // A header of any other length than the program's claim: every batch must be one the judge can judge.
    bytes memory _short = new bytes(headerLength(hub.logBytecode() + 4));
    vm.prank(POSTER);
    vm.expectRevert(BadShape.selector);
    hub.postMessages(1, _short, _words);
    bytes memory _long = new bytes(headerLength(hub.logBytecode() + 6));
    vm.prank(POSTER);
    vm.expectRevert(BadShape.selector);
    hub.postMessages(1, _long, _words);
    // Only the hub closes a batch; the poster's posts once.
    vm.expectRevert(NotHub.selector);
    uploads.closeBatch(POSTER, 1);
    vm.prank(POSTER);
    hub.postMessages(1, header(), _words);
    vm.prank(POSTER);
    vm.expectRevert(UnknownUpload.selector);
    hub.postMessages(1, header(), _words);
    // An upload with no entry is no batch.
    bytesClose(2);
    vm.prank(POSTER);
    vm.expectRevert(EmptyUpload.selector);
    hub.postMessages(2, header(), new bytes32[](0));
  }

  function test_an_upload_holds_at_most_256_entries () public {
    for (uint256 k = 0; k < 256; ++k) {
      put(1, entry(a, k));
    }
    vm.expectRevert(TooManyEntries.selector);
    put(1, entry(a, 256));
  }

  function test_gas_of_appending_and_closing () public {
    E memory _e = entry(a, 0);
    vm.prank(POSTER);
    uint256 _g = gasleft();
    uploads.appendEntry(1, _e.machine, _e.kind, _e.pid, _e.outputs, _e.payload);
    emit log_named_uint("first entry, gas", _g - gasleft());
    _e = entry(a, 1);
    vm.prank(POSTER);
    _g = gasleft();
    uploads.appendEntry(1, _e.machine, _e.kind, _e.pid, _e.outputs, _e.payload);
    emit log_named_uint("second entry, gas", _g - gasleft());
    for (uint256 k = 2; k < 64; ++k) {
      put(1, entry(k % 2 == 0 ? a : b, k));
    }
    bytes32[] memory _words = new bytes32[](64);
    for (uint256 k = 0; k < 64; ++k) {
      _words[k] = word(entry(k < 2 ? a : (k % 2 == 0 ? a : b), k));
    }
    bytesClose(1);
    vm.prank(POSTER);
    _g = gasleft();
    hub.postMessages(1, header(), _words);
    emit log_named_uint("close of 64 entries over 2 machines, gas", _g - gasleft());
  }
}
