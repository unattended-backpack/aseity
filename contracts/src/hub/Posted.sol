// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { F } from "../verifier/F.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Posted
  @author Tim Clancy <tim-clancy.gwei>

  The posted-batch standard's formats (`docs/posted-standard.md`): every hash a
  posted batch, its entries and its verdicts are bound by, as the hub computes
  them. The Rust (`crates/hub/src/posted.rs`) and the guest compute the same,
  held to the same vectors (`artifacts/posted/vectors.json`). Each preimage is
  a whole number of 16-byte cells; numbers are big-endian words, tags are
  16-byte cells of ASCII then zeros.

  @custom:date December 14th, 2026.
*/
library Posted {

  /// The words a list holds, at most.
  uint256 internal constant FANOUT = 16;

  /// The entries a batch holds, at most.
  uint256 internal constant MAX_BATCH = 256;

  /// The bytes of a credential's outputs before its tags.
  uint256 internal constant OUTPUT_HEAD = 192;

  bytes16 internal constant TAG_MSG = "hub/msg";
  bytes16 internal constant TAG_CRED = "hub/cred";
  bytes16 internal constant TAG_TAG = "hub/tag";
  bytes16 internal constant TAG_DKEY = "hub/dkey";
  bytes16 internal constant TAG_BAT = "hub/bat";
  bytes16 internal constant TAG_BFCT = "hub/bfct";
  bytes8 internal constant TAG_LIST = "hub/list";

  /// Accepted and rejected, as the verdict chain numbers them.
  uint256 internal constant ACCEPTED = 1;
  uint256 internal constant REJECTED = 2;

  /// `H(pid | H(outputs) | "hub/cred")`.
  function credentialInput (
    bytes32 _pid,
    bytes memory _outputs
  ) internal pure returns (bytes32) {
    return keccak256(abi.encodePacked(_pid, keccak256(_outputs), TAG_CRED));
  }

  /// `H(machine | kind | pid | H(outputs) | "hub/msg")`, 144 bytes.
  function messageWord (
    uint256 _machine,
    uint256 _kind,
    bytes32 _pid,
    bytes32 _outputsHash
  ) internal pure returns (bytes32) {
    return keccak256(
      abi.encodePacked(_machine, _kind, _pid, _outputsHash, TAG_MSG)
    );
  }

  /// `H("hub/tag" | chain | hub | machine | secret | x)`.
  function tag (
    uint256 _chain,
    address _hub,
    uint256 _machine,
    bytes32 _secret,
    bytes32 _x
  ) internal pure returns (bytes32) {
    return keccak256(
      abi.encodePacked(
        TAG_TAG, _chain, uint256(uint160(_hub)), _machine, _secret, _x
      )
    );
  }

  /// `H("hub/dkey" | chain | hub | machine | secret)`.
  function disclosedKey (
    uint256 _chain,
    address _hub,
    uint256 _machine,
    bytes32 _secret
  ) internal pure returns (bytes32) {
    return keccak256(
      abi.encodePacked(TAG_DKEY, _chain, uint256(uint160(_hub)), _machine, _secret)
    );
  }

  /**
    An entry's hash: `H(machine | kind | pid | flat(outputs) | flat(payload))`,
    160 bytes, `flat` the standard's stream hash, so that a leaf reads the
    outputs and the payload as it reads any stream.
  */
  function entryHash (
    uint256 _machine,
    uint256 _kind,
    bytes32 _pid,
    bytes memory _outputs,
    bytes memory _payload
  ) internal pure returns (bytes32) {
    return keccak256(
      abi.encodePacked(_machine, _kind, _pid, flat(_outputs), flat(_payload))
    );
  }

  /**
    `Codec.flat` of bytes in memory: the bytes zero-padded to whole chunks of
    272, then a word whose first two bytes are the length, the low one first.
  */
  function flat (
    bytes memory _stream
  ) internal pure returns (bytes32) {
    uint256 n = _stream.length;
    uint256 _padded = (n + 271) / 272 * 272;
    bytes memory _buf = new bytes(_padded + 32);
    for (uint256 i = 0; i < n; ++i) {
      _buf[i] = _stream[i];
    }
    _buf[_padded] = bytes1(uint8(n & 0xff));
    _buf[_padded + 1] = bytes1(uint8(n >> 8));
    return keccak256(_buf);
  }

  /// A machine's running entries hash, one entry further: `H(e | H(entry))`.
  function entriesStep (
    bytes32 _e,
    bytes32 _entryHash
  ) internal pure returns (bytes32) {
    return keccak256(abi.encodePacked(_e, _entryHash));
  }

  /**
    The batch's entries hash over each machine's `(machine, e, count)`, in
    ascending machine order.
  */
  function entriesHash (
    uint256[] memory _machines,
    bytes32[] memory _es,
    uint256[] memory _counts
  ) internal pure returns (bytes32) {
    bytes memory _parts;
    for (uint256 k = 0; k < _machines.length; ++k) {
      _parts = abi.encodePacked(_parts, _machines[k], _es[k], _counts[k]);
    }
    return keccak256(_parts);
  }

  /// `batchId = H(upload id | U | H(header) | word | E)`.
  function batchId (
    bytes32 _upload,
    bytes32 _fingerprint,
    bytes32 _header,
    bytes32 _word,
    bytes32 _entries
  ) internal pure returns (bytes32) {
    return keccak256(
      abi.encodePacked(_upload, _fingerprint, _header, _word, _entries)
    );
  }

  /// A machine's marker: `H(batchId | e | timestamp | "hub/bat")`, 112 bytes.
  function marker (
    bytes32 _batch,
    bytes32 _e,
    uint256 _time
  ) internal pure returns (bytes32) {
    return keccak256(abi.encodePacked(_batch, _e, _time, TAG_BAT));
  }

  /**
    The batch fact: `H(batchId | U | H(header) | word | "hub/bfct" | zero
    cell)`, 160 bytes.
  */
  function batchFact (
    bytes32 _batch,
    bytes32 _fingerprint,
    bytes32 _header,
    bytes32 _word
  ) internal pure returns (bytes32) {
    return keccak256(
      abi.encodePacked(_batch, _fingerprint, _header, _word, TAG_BFCT, bytes16(0))
    );
  }

  /// The verdict chain, one batch further: `H(vacc | batchId | verdict)`.
  function verdictStep (
    bytes32 _vacc,
    bytes32 _batch,
    uint256 _verdict
  ) internal pure returns (bytes32) {
    return keccak256(abi.encodePacked(_vacc, _batch, _verdict));
  }

  /// A step's inbox word: `H(acc | vacc)`.
  function inbox (
    bytes32 _acc,
    bytes32 _vacc
  ) internal pure returns (bytes32) {
    return keccak256(abi.encodePacked(_acc, _vacc));
  }

  /**
    The word of a list of `words`: the words, zeros up to `FANOUT`, the tag and
    the count as the field element `g^n`, low byte first. `Hub.list`.
  */
  function list (
    bytes32[] memory _words
  ) internal pure returns (bytes32) {
    uint256 n = _words.length;
    bytes memory _buffer = new bytes(32 * FANOUT + 32);
    for (uint256 k = 0; k < n; ++k) {
      bytes32 _w = _words[k];
      assembly ("memory-safe") {
        mstore(add(_buffer, add(32, shl(5, k))), _w)
      }
    }
    uint256 _tail =
      (uint256(uint64(TAG_LIST)) << 192) | (F.swap64(1 << n) << 128);
    bytes32 _out;
    assembly ("memory-safe") {
      mstore(add(_buffer, add(32, shl(5, FANOUT))), _tail)
      _out := keccak256(add(_buffer, 32), add(shl(5, FANOUT), 16))
    }
    return _out;
  }

  /**
    The canonical left-packed list tree over a batch's message words: one list
    of up to sixteen, or the list of the lists of each sixteen in turn.
  */
  function aggregateWord (
    bytes32[] memory _words
  ) internal pure returns (bytes32) {
    uint256 n = _words.length;
    if (n <= FANOUT) {
      return list(_words);
    }
    bytes32[] memory _lists = new bytes32[]((n + FANOUT - 1) / FANOUT);
    for (uint256 c = 0; c < _lists.length; ++c) {
      uint256 _from = c * FANOUT;
      uint256 _to = _from + FANOUT < n ? _from + FANOUT : n;
      bytes32[] memory _chunk = new bytes32[](_to - _from);
      for (uint256 k = _from; k < _to; ++k) {
        _chunk[k - _from] = _words[k];
      }
      _lists[c] = list(_chunk);
    }
    return list(_lists);
  }
}
