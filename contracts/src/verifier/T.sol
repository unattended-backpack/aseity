// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { ProofExhausted, GrindingNonce, GrindWithoutChallenge } from
  "./Errors.sol";
import { F } from "./F.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title T
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Proof transport and Fiat-Shamir. Ported from
  `vendor/leanVM/crates/verifier/src/transcript.rs`.

  The transcript is a chain of `KECCAK256` (`chain_hash`). Its state is a
  digest. A step hashes the state, each waiting scalar (at most four) as 32
  bytes, its three limbs and then its tag, each a little-endian lane, and a
  4-byte suffix, the count of scalars: `36 + 32k` bytes for `k <= 3`. Four
  scalars are 172 bytes: the state, three scalars, the count as an 8-byte word,
  the fourth scalar, the 4-byte count; Keccak-256 takes them in two blocks, so
  that step is two permutations of the Rust verifier's trace. The digest is the
  next state. Read as four little-endian lanes, it gives the challenge `(lane0
  + lane3, lane1 + lane3, lane2)` and a grind's proof of work, `lane3`.

  The proof reaches a stage as two calldata slices: `front`, read forward, every
  absorbed value in transcript order (a scalar 24 bytes, a digest 32), and
  `back`, read from its end, the Merkle openings.

  @custom:date December 16th, 2026.
*/
library T {

  /**
    A transcript in flight: the chain's state, its waiting scalars, a grind's
    waiting challenge, and the unread bytes of the proof's two slices.

    @param st The chain's state.
    @param pend The waiting scalars, each as the 32 bytes a step hashes: its 24
      transport bytes, then its tag as a little-endian lane.
    @param n The number of waiting scalars, at most four.
    @param ground The challenge a grind drew, which the next `sample` returns.
    @param grounded One while `ground` waits for `sample`, else zero.
    @param perms The permutations so far, the seed's included: a step of four
      scalars is two.
    @param fp The front slice's read position, moving up. The slices' unread
      bytes, as calldata offsets: [fp, fe) and [bs, bp).
    @param fe The end of the front slice, which `fp` reads toward.
    @param bs The start of the back slice, which `bp` reads down toward.
    @param bp The back slice's read position, moving down from its end.
  */
  struct Tr {
    uint256 st;
    uint256[4] pend;
    uint256 n;
    uint256 ground;
    uint256 grounded;
    uint256 perms;
    uint256 fp;
    uint256 fe;
    uint256 bs;
    uint256 bp;
  }

  /// The tag of a sent scalar.
  uint256 private constant DS_OBSERVE = 1;

  /// The tag of a grind's nonce.
  uint256 private constant DS_POW_NONCE = 4;

  /**
    The words a transcript takes in a state: the chain's state, 4 waiting
    scalars, their count, the challenge a grind drew, whether it still waits,
    and the steps so far.
  */
  uint256 internal constant SPONGE_WORDS = 9;

  /**
    The seed: the hash of the IV, the public input and the seed's suffix, `ff
    00 00 00`.

    @param _t The transcript to seed.
    @param _iv The Fiat-Shamir IV.
    @param _publicInput The public input.
  */
  function init (
    Tr memory _t,
    bytes32 _iv,
    bytes32 _publicInput
  ) internal pure {
    uint256 _seed;
    assembly ("memory-safe") {
      let p := mload(0x40)
      mstore(p, _iv)
      mstore(add(p, 32), _publicInput)
      mstore(add(p, 64), shl(248, 0xff))
      _seed := keccak256(p, 68)
    }
    _t.st = _seed;
    _t.perms = 1;
  }

  /**
    Resumes a transcript from the words `store` left, over the next stage's
    proof slices.

    @param _t The transcript to fill.
    @param _words The `SPONGE_WORDS` words `store` wrote.
    @param _front The front slice, read forward.
    @param _back The back slice, read from its end.
  */
  function load (
    Tr memory _t,
    uint256[] memory _words,
    bytes calldata _front,
    bytes calldata _back
  ) internal pure {
    unchecked {
      _t.st = _words[0];
      for (uint256 i = 0; i < 4; ++i) {
        _t.pend[i] = _words[1 + i];
      }
      (_t.n, _t.ground, _t.grounded, _t.perms) = (_words[5], _words[6],
      _words[7], _words[8]);
      uint256 _fp;
      uint256 _bs;
      assembly ("memory-safe") {
        _fp := _front.offset
        _bs := _back.offset
      }
      (_t.fp, _t.fe, _t.bs, _t.bp) = (_fp, _fp + _front.length, _bs,
      _bs + _back.length);
    }
  }

  /**
    The transcript's state as `SPONGE_WORDS` words, for the next stage to
    `load`. Slots past the waiting count are zero; the slices' offsets are not
    kept.

    @param _t The transcript.

    @return _ The words, in the order `SPONGE_WORDS` lists them.
  */
  function store (
    Tr memory _t
  ) internal pure returns (uint256[] memory) {
    uint256[] memory _wordsOutput;
    unchecked {
      _wordsOutput = new uint256[](SPONGE_WORDS);
      _wordsOutput[0] = _t.st;
      for (uint256 i = 0; i < 4; ++i) {
        _wordsOutput[1 + i] = i < _t.n ? _t.pend[i] : 0;
      }
      (_wordsOutput[5], _wordsOutput[6], _wordsOutput[7], _wordsOutput[8]) = (
      _t.n, _t.ground, _t.grounded, _t.perms);
    }
    return _wordsOutput;
  }

  /**
    Both slices are read to their ends.

    @param _t The transcript.

    @return _ True when nothing is left unread.
  */
  function consumed (
    Tr memory _t
  ) internal pure returns (bool) {
    return _t.fp == _t.fe && _t.bp == _t.bs;
  }

  /**
    One step: the state, the waiting scalars and the suffix, hashed
    (`chain_hash`).

    @param _t The transcript.
  */
  function step (
    Tr memory _t
  ) private pure {
    unchecked {
      uint256 n = _t.n;
      uint256 _st = _t.st;
      uint256[4] memory _pend = _t.pend;
      assembly ("memory-safe") {
        let p := mload(0x40)
        mstore(p, _st)
        switch lt(n, 4)
        case 1 {
          for {
            let i := 0
          } lt(i, n) {
            i := add(i, 1)
          } {
            mstore(add(p, shl(5, add(i, 1))), mload(add(_pend, shl(5, i))))
          }

          // The count, then the 28 zeros after it are past the message.
          mstore(add(p, shl(5, add(n, 1))), shl(248, n))
          _st := keccak256(p, add(36, shl(5, n)))
        }
        default {

          /*
            Three scalars, the count as an 8-byte word that ends the first
            block, the fourth scalar, the count.
          */
          mstore(add(p, 32), mload(_pend))
          mstore(add(p, 64), mload(add(_pend, 32)))
          mstore(add(p, 96), mload(add(_pend, 64)))
          mstore(add(p, 128), shl(248, 4))
          mstore(add(p, 136), mload(add(_pend, 96)))
          mstore(add(p, 168), shl(248, 4))
          _st := keccak256(p, 172)
        }
      }
      _t.st = _st;
      _t.perms += n == 4 ? 2 : 1;
      _t.n = 0;
    }
  }

  /**
    A waiting scalar, as the 32 bytes a step hashes.

    @param _t The transcript.
    @param _chunk The scalar's 24 transport bytes, then its tag as a
      little-endian lane.
  */
  function absorb (
    Tr memory _t,
    uint256 _chunk
  ) private pure {
    unchecked {

      // A grind is followed by a challenge.
      if (_t.grounded != 0) {
        revert GrindWithoutChallenge();
      }
      if (_t.n == 4) {
        step(_t);
      }
      _t.pend[_t.n++] = _chunk;
    }
  }

  /**
    The challenge the state holds: its lanes, little-endian, `(lane0 + lane3,
    lane1 + lane3, lane2)`.

    @param _t The transcript.

    @return _ The challenge, an element of E.
  */
  function challenge (
    Tr memory _t
  ) private pure returns (uint256) {
    uint256 w = F.swap256(_t.st);
    unchecked {
      return (w & F.M192) ^ ((w >> 192) * 0x10000000000000001);
    }
  }

  /**
    The next challenge: the one a grind drew, if it waits; else a step over the
    waiting scalars and the challenge of its digest.

    @param _t The transcript.

    @return _ The challenge, an element of E.
  */
  function sample (
    Tr memory _t
  ) internal pure returns (uint256) {
    if (_t.grounded != 0) {
      _t.grounded = 0;
      return _t.ground;
    }
    step(_t);
    return challenge(_t);
  }

  /**
    `count` challenges in order, each by `sample`.

    @param _t The transcript.
    @param _count The number of challenges.

    @return _ The challenges.
  */
  function samples (
    Tr memory _t,
    uint256 _count
  ) internal pure returns (uint256[] memory) {
    uint256[] memory _outOutput;
    unchecked {
      _outOutput = new uint256[](_count);
      for (uint256 i = 0; i < _count; ++i) {
        _outOutput[i] = sample(_t);
      }
    }
    return _outOutput;
  }

  /**
    The next scalar of the front slice, unabsorbed, as the chunk a step hashes:
    its 24 transport bytes, `c0`, `c1` then `c2`, each little-endian, then the
    tag `tag`.

    @param _t The transcript.
    @param _tag The tag.

    @return _ The chunk. Reverts with `ProofExhausted` past the slice's end.
  */
  function next (
    Tr memory _t,
    uint256 _tag
  ) private pure returns (uint256) {
    uint256 _chunkOutput;
    unchecked {
      uint256 _pos = _t.fp;
      if (_pos + 24 > _t.fe) {
        revert ProofExhausted();
      }
      _t.fp = _pos + 24;
      assembly ("memory-safe") {
        _chunkOutput := or(
          and(calldataload(_pos), not(0xFFFFFFFFFFFFFFFF)), shl(56, _tag)
        )
      }
    }
    return _chunkOutput;
  }

  /**
    The next scalar of the front slice, absorbed.

    @param _t The transcript.

    @return _ The scalar, an element of E.
  */
  function scalar (
    Tr memory _t
  ) internal pure returns (uint256) {
    uint256 _chunk = next(_t, DS_OBSERVE);
    absorb(_t, _chunk);
    return F.scalarOf(_chunk);
  }

  /**
    `count` scalars of the front slice in order, each absorbed.

    @param _t The transcript.
    @param _count The number of scalars.

    @return _ The scalars.
  */
  function scalars (
    Tr memory _t,
    uint256 _count
  ) internal pure returns (uint256[] memory) {
    uint256[] memory _outOutput;
    unchecked {
      _outOutput = new uint256[](_count);
      for (uint256 i = 0; i < _count; ++i) {
        _outOutput[i] = scalar(_t);
      }
    }
    return _outOutput;
  }

  /**
    A digest of the front slice, its 32 bytes, absorbed as its two halves, each
    a scalar whose top limb is zero.

    @param _t The transcript.

    @return _ The digest. Reverts with `ProofExhausted` past the slice's end.
  */
  function digest (
    Tr memory _t
  ) internal pure returns (bytes32) {
    uint256 _d;
    unchecked {
      uint256 _pos = _t.fp;
      if (_pos + 32 > _t.fe) {
        revert ProofExhausted();
      }
      _t.fp = _pos + 32;
      assembly ("memory-safe") {
        _d := calldataload(_pos)
      }
      absorb(_t, ((_d >> 128) << 128) | (DS_OBSERVE << 56));
      absorb(_t, (_d << 128) | (DS_OBSERVE << 56));
    }
    return bytes32(_d);
  }

  /**
    The nonce, a scalar, is absorbed with its own tag, and the step that draws
    the next challenge must leave the fourth lane of its digest, bytes 24 to 32
    as a little-endian word, with the low `bits` bits zero. A grind of zero bits
    is nothing: no nonce, no step.

    @param _t The transcript.
    @param _bits The bits of proof of work; zero for none.
  */
  function grind (
    Tr memory _t,
    uint256 _bits
  ) internal pure {
    unchecked {
      if (_bits == 0) {
        return;
      }
      absorb(_t, next(_t, DS_POW_NONCE));
      step(_t);
      _t.ground = challenge(_t);
      _t.grounded = 1;
      uint256 _mask = _bits >= 64 ? F.M64 : (1 << _bits) - 1;
      if (F.swap64(_t.st) & _mask != 0) {
        revert GrindingNonce();
      }
    }
  }

  /**
    One sumcheck round: the round polynomial of `count` coefficients, its
    challenge, the next claim. With `equality` the round is `(1 + r) q(0) +
    r q(1) == claim` and the proof carries `c1, c2, ...`; without, `q(0) + q(1)
    == claim` and it carries `c0, c2, c3, ...`.

    @param _t The transcript.
    @param _count The number of coefficients of the round polynomial.
    @param _claim The claim the round checks.
    @param _withEquality Whether the round carries an equality factor.
    @param _equality The equality factor, `r` above; ignored without
      `withEquality`.

    @return _ The round's challenge.
    @return _ The next claim: the round polynomial at the challenge.
  */
  function sumcheckRound (
    Tr memory _t,
    uint256 _count,
    uint256 _claim,
    bool _withEquality,
    uint256 _equality
  ) internal pure returns (uint256, uint256) {
    uint256 _challengeOutput;
    uint256 _nextOutput;
    unchecked {
      uint256[] memory _poly = new uint256[](_count);
      uint256 _sum;
      if (_withEquality) {
        for (uint256 i = 1; i < _count; ++i) {
          _sum ^= (_poly[i] = scalar(_t));
        }
        _poly[0] = _claim ^ F.mul(_equality, _sum);
      } else {
        _poly[0] = scalar(_t);
        for (uint256 i = 2; i < _count; ++i) {
          _sum ^= (_poly[i] = scalar(_t));
        }
        _poly[1] = _claim ^ _sum;
      }
      _challengeOutput = sample(_t);
      for (uint256 i = _count; i > 0; --i) {
        _nextOutput = F.mul(_nextOutput, _challengeOutput) ^ _poly[i - 1];
      }
    }
    return (_challengeOutput, _nextOutput);
  }

  /**
    A sumcheck of `rounds` rounds without equality factors: its point, and the
    claim it leaves.

    @param _t The transcript.
    @param _claim The initial claim.
    @param _count The number of coefficients of each round polynomial.
    @param _rounds The number of rounds.

    @return _ The point, one challenge a round.
    @return _ The claim it leaves.
  */
  function sumcheck (
    Tr memory _t,
    uint256 _claim,
    uint256 _count,
    uint256 _rounds
  ) internal pure returns (uint256[] memory, uint256) {
    uint256[] memory _pointOutput;
    unchecked {
      _pointOutput = new uint256[](_rounds);
      for (uint256 i = 0; i < _rounds; ++i) {
        (_pointOutput[i], _claim) = sumcheckRound(_t, _count, _claim, false, 0);
      }
      return (_pointOutput, _claim);
    }
  }

  /**
    A sumcheck whose round `i` carries the equality factor `equalities[from +
    i]`.

    @param _t The transcript.
    @param _claim The initial claim.
    @param _count The number of coefficients of each round polynomial.
    @param _equalities The equality factors.
    @param _from The index of the first round's factor.
    @param _rounds The number of rounds.

    @return _ The point, one challenge a round.
    @return _ The claim it leaves.
  */
  function sumcheckEq (
    Tr memory _t,
    uint256 _claim,
    uint256 _count,
    uint256[] memory _equalities,
    uint256 _from,
    uint256 _rounds
  ) internal pure returns (uint256[] memory, uint256) {
    uint256[] memory _pointOutput;
    unchecked {
      _pointOutput = new uint256[](_rounds);
      for (uint256 i = 0; i < _rounds; ++i) {
        (_pointOutput[i], _claim) = sumcheckRound(
          _t, _count, _claim, true, _equalities[_from + i]
        );
      }
      return (_pointOutput, _claim);
    }
  }

  /**
    The last `n` bytes the back slice has left: the calldata offset they start
    at.

    @param _t The transcript.
    @param _n The number of bytes to take.

    @return _ The calldata offset they start at. Reverts with `ProofExhausted`
      if fewer than `n` are left.
  */
  function back (
    Tr memory _t,
    uint256 _n
  ) internal pure returns (uint256) {
    uint256 _posOutput;
    unchecked {
      if (_t.bp < _t.bs + _n) {
        revert ProofExhausted();
      }
      _posOutput = _t.bp - _n;
      _t.bp = _posOutput;
    }
    return _posOutput;
  }
}

