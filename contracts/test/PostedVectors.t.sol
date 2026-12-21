// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Posted } from "../src/hub/Posted.sol";
import { Test } from "forge-std/Test.sol";

/**
  The posted-batch standard's formats in Solidity, held to the vectors Rust
  writes (`crates/hub/tests/posted_vectors.rs`, `artifacts/posted/vectors.json`)
  from the same fixed inputs.
*/
contract PostedVectorsTest is Test {

  string json;
  address constant HUB = address(0x1111111111111111111111111111111111111111);

  function setUp () public {
    json = vm.readFile("../artifacts/posted/vectors.json");
  }

  function v (string memory _key) internal view returns (bytes32) {
    return vm.parseJsonBytes32(json, string.concat(".", _key));
  }

  function b (string memory _key) internal view returns (bytes memory) {
    return vm.parseJsonBytes(json, string.concat(".", _key));
  }

  function w (uint8 _n) internal pure returns (bytes32) {
    return keccak256(abi.encodePacked(_n));
  }

  function outputs (bool _key) internal pure returns (bytes memory _o) {
    _o = abi.encodePacked(
      keccak256("payload"), uint256(1), uint256(uint160(HUB)), uint256(3),
      uint256(2), w(1), w(2)
    );
    if (_key) {
      _o = abi.encodePacked(_o, w(7));
    }
  }

  function test_the_messages_formats () public view {
    assertEq(outputs(false), b("outputs_plain"));
    assertEq(outputs(true), b("outputs_open"));
    assertEq(Posted.credentialInput(w(9), outputs(false)), v("credential_input"));
    assertEq(Posted.messageWord(3, 1, w(9), keccak256(outputs(false))), v("message_word"));
    assertEq(Posted.tag(1, HUB, 3, w(3), w(4)), v("tag"));
    assertEq(Posted.disclosedKey(1, HUB, 3, w(3)), v("disclosed_key"));
  }

  function entry (uint256 _k) internal pure returns (bytes32) {
    if (_k == 0) return Posted.entryHash(3, 1, w(9), outputs(false), "payload");
    if (_k == 1) return Posted.entryHash(3, 2, w(8), outputs(true), "payload");
    bytes memory _payload = new bytes(1456);
    for (uint256 i = 0; i < 1456; ++i) _payload[i] = 0xab;
    return Posted.entryHash(5, 1, w(9), outputs(false), _payload);
  }

  function test_the_batchs_formats () public view {
    assertEq(entry(0), v("entry_0"));
    bytes32 _e3 = Posted.entriesStep(Posted.entriesStep(0, entry(0)), entry(1));
    bytes32 _e5 = Posted.entriesStep(0, entry(2));
    assertEq(_e3, v("entries_3"));
    assertEq(_e5, v("entries_5"));
    uint256[] memory _machines = new uint256[](2);
    bytes32[] memory _es = new bytes32[](2);
    uint256[] memory _counts = new uint256[](2);
    (_machines[0], _machines[1]) = (3, 5);
    (_es[0], _es[1]) = (_e3, _e5);
    (_counts[0], _counts[1]) = (2, 1);
    assertEq(Posted.entriesHash(_machines, _es, _counts), v("entries_hash"));
    bytes32[] memory _words = new bytes32[](3);
    _words[0] = Posted.messageWord(3, 1, w(9), keccak256(outputs(false)));
    _words[1] = Posted.messageWord(3, 2, w(8), keccak256(outputs(true)));
    _words[2] = Posted.messageWord(5, 1, w(9), keccak256(outputs(false)));
    assertEq(Posted.aggregateWord(_words), v("aggregate_3"));
    assertEq(keccak256(abi.encode(address(0x2222222222222222222222222222222222222222), uint256(42))), v("upload_id"));
    bytes32 _batch = Posted.batchId(
      v("upload_id"), v("fingerprint"), v("header_hash"), v("aggregate_3"), v("entries_hash")
    );
    assertEq(_batch, v("batch_id"));
    assertEq(Posted.marker(_batch, _e3), v("marker"));
    assertEq(Posted.batchFact(_batch, v("fingerprint"), v("header_hash"), v("aggregate_3")), v("batch_fact"));
    bytes32 _v1 = Posted.verdictStep(0, _batch, Posted.ACCEPTED);
    assertEq(_v1, v("verdict_1"));
    bytes32 _v2 = Posted.verdictStep(_v1, w(5), Posted.REJECTED);
    assertEq(_v2, v("verdict_2"));
    assertEq(Posted.inbox(w(6), _v2), v("inbox"));
  }

  function test_the_aggregate_tree () public view {
    bytes32[] memory _words = new bytes32[](64);
    for (uint256 k = 0; k < 64; ++k) {
      _words[k] = w(uint8(k));
    }
    uint256[4] memory _sizes = [uint256(1), 16, 17, 64];
    string[4] memory _keys = ["aggregate_1", "aggregate_16", "aggregate_17", "aggregate_64"];
    for (uint256 s = 0; s < 4; ++s) {
      bytes32[] memory _some = new bytes32[](_sizes[s]);
      for (uint256 k = 0; k < _sizes[s]; ++k) {
        _some[k] = _words[k];
      }
      assertEq(Posted.aggregateWord(_some), v(_keys[s]));
    }
  }

  function test_the_header_and_upload () public view {
    bytes memory _cells;
    // Four words of 24 bytes, each its three limbs little-endian: 96 bytes, a whole number of 16-byte cells.
    uint64[3][4] memory _scalars =
      [[uint64(1), 2, 3], [uint64(4), 5, 6], [uint64(7), 8, 9], [uint64(10), 11, 12]];
    for (uint256 k = 0; k < 4; ++k) {
      _cells = abi.encodePacked(_cells, le(_scalars[k][0]), le(_scalars[k][1]), le(_scalars[k][2]));
    }
    assertEq(keccak256(_cells), v("header_hash"));
    bytes memory _upload = new bytes(10000);
    for (uint256 k = 0; k < 10000; ++k) {
      _upload[k] = bytes1(uint8(k * 7 % 251));
    }
    bytes32 _chain = 0;
    for (uint256 at = 0; at < 10000; at += 4096) {
      uint256 _end = at + 4096 < 10000 ? at + 4096 : 10000;
      bytes memory _block = new bytes(_end - at);
      for (uint256 i = at; i < _end; ++i) _block[i - at] = _upload[i];
      _chain = keccak256(abi.encode(_chain, keccak256(_block)));
    }
    assertEq(keccak256(abi.encodePacked(bytes16("pcs/upld"), _chain, le(10000), bytes24(0))), v("fingerprint"));
  }

  function le (uint64 _x) internal pure returns (bytes8) {
    uint64 _r;
    for (uint256 i = 0; i < 8; ++i) {
      _r = (_r << 8) | ((_x >> (8 * i)) & 0xff);
    }
    return bytes8(_r);
  }
}
