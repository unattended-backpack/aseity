// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Hub } from "../src/hub/Hub.sol";
import {
  Uploads, UploadClosed, EmptyUpload, UploadTooLong
} from "../src/hub/Uploads.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test } from "forge-std/Test.sol";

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
  The uploads a batch of posted messages rides on, with every root believed: an
  aggregate uploaded in parts under a fingerprint no cut changes, and the batch
  word the hub computes over the message words.
*/
contract PostedTest is Test {

  Hub hub;
  Uploads uploads;
  address constant POSTER = address(0xb0b);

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
      Verifier(address(new Believer())),
      Program({ iv: 0, logBytecode: 19, root: 0, logInvRate: 0 })
    );
    uploads = hub.uploads();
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
    _proof = shaped(_proof);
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
    bytes memory _proof = shaped(bytesOf(3 * 4096 + 1000, 1));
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
    uploads.append(1, shaped(bytesOf(200, 2)));
    vm.expectRevert(UploadClosed.selector);
    uploads.append(1, shaped(bytesOf(200, 2)));
    vm.expectRevert(EmptyUpload.selector);
    uploads.append(2, "");
    vm.expectRevert(EmptyUpload.selector);
    uploads.close(3);
    uploads.close(1);
    vm.expectRevert(UploadClosed.selector);
    uploads.close(1);
    vm.expectRevert(UploadTooLong.selector);
    uploads.append(4, shaped(bytesOf(512 * 1024 + 1, 3)));
    vm.stopPrank();
    // Another account's append is to another upload.
    vm.prank(address(0xa11ce));
    uploads.append(1, shaped(bytesOf(4096, 4)));
    (bytes32 _theirs, ) = uploads.closed(uploads.id(address(0xa11ce), 1));
    assertEq(_theirs, bytes32(0));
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
}
