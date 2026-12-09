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

  The transcript is a chain of `KECCAK256`. Its state is a digest. A step hashes
  the state, the waiting scalars (at most four, as their sixteen transport
  bytes) and their tags as four bytes, a zero for none: `36 + 16k` bytes for `k`
  scalars. The digest is the next state; its first sixteen bytes are a
  challenge, as a scalar travels, and the eight after them a grind's proof of
  work, a little-endian word.

  The proof reaches a stage as two calldata slices: `front`, read forward, every
  absorbed value in transcript order, and `back`, read from its end, the Merkle
  openings.

  @custom:date December 9th, 2026.
*/
library T {

  /**
    A transcript in flight: the chain's state, its waiting scalars, a grind's
    waiting challenge, and the unread bytes of the proof's two slices.

    @param st The chain's state.
    @param pend The waiting scalars, each as its sixteen transport bytes.
    @param n The number of waiting scalars, at most four.
    @param ground The challenge a grind drew, which the next `sample` returns.
    @param grounded One while `ground` waits for `sample`, else zero.
    @param perms The steps so far, the seed's included.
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
    The seed: the hash of the IV, the public input and the seed's tag word, `ff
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
    One step: the state, the waiting scalars and their tags, hashed. Every
    waiting scalar is a sent one but the last, whose tag is `lastTag`.

    @param _t The transcript.
    @param _lastTag The last waiting scalar's tag.
  */
  function step (
    Tr memory _t,
    uint256 _lastTag
  ) private pure {
    unchecked {
      uint256 n = _t.n;
      uint256 _st = _t.st;
      uint256[4] memory _pend = _t.pend;
      assembly ("memory-safe") {
        let p := mload(0x40)
        mstore(p, _st)
        let q := add(p, 32)
        let _tags := 0
        for {
          let i := 0
        } lt(i, n) {
          i := add(i, 1)
        } {

          // Sixteen bytes; the sixteen zeros after them are the next write's.
          mstore(q, shl(128, mload(add(_pend, shl(5, i)))))
          q := add(q, 16)
          _tags := or(shl(8, _tags), DS_OBSERVE)
        }
        if n {

          /*
            The last tag, then the tags to the top four bytes, the first
            scalar's first.
          */
          _tags := shl(
            sub(256, shl(3, n)), xor(_tags, xor(DS_OBSERVE, _lastTag))
          )
        }
        mstore(q, _tags)
        _st := keccak256(p, add(36, shl(4, n)))
      }
      _t.st = _st;
      _t.n = 0;
      ++_t.perms;
    }
  }

  /**
    A waiting scalar, as its transport bytes.

    @param _t The transcript.
    @param _raw The scalar's sixteen transport bytes, in the low half of the
      word.
  */
  function absorb (
    Tr memory _t,
    uint256 _raw
  ) private pure {
    unchecked {

      // A grind is followed by a challenge.
      if (_t.grounded != 0) {
        revert GrindWithoutChallenge();
      }
      if (_t.n == 4) {
        step(_t, DS_OBSERVE);
      }
      _t.pend[_t.n++] = _raw;
    }
  }

  /**
    The challenge the state holds: its first sixteen bytes, as a scalar travels.

    @param _t The transcript.

    @return _ The challenge, an element of E.
  */
  function challenge (
    Tr memory _t
  ) private pure returns (uint256) {
    return F.swap128(_t.st >> 128);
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
    step(_t, DS_OBSERVE);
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
    The next scalar of the front slice, unabsorbed, as its transport bytes:
    sixteen, `c0` then `c1`, each little-endian.

    @param _t The transcript.

    @return _ The sixteen bytes, in the low half of the word. Reverts with
      `ProofExhausted` past the slice's end.
  */
  function next (
    Tr memory _t
  ) private pure returns (uint256) {
    uint256 _rawOutput;
    unchecked {
      uint256 _pos = _t.fp;
      if (_pos + 16 > _t.fe) {
        revert ProofExhausted();
      }
      _t.fp = _pos + 16;
      assembly ("memory-safe") {
        _rawOutput := shr(128, calldataload(_pos))
      }
    }
    return _rawOutput;
  }

  /**
    The next scalar of the front slice, absorbed.

    @param _t The transcript.

    @return _ The scalar, an element of E.
  */
  function scalar (
    Tr memory _t
  ) internal pure returns (uint256) {
    uint256 _raw = next(_t);
    absorb(_t, _raw);
    return F.swap128(_raw);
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
    A digest travels as two scalars, its bytes in order.

    @param _t The transcript.

    @return _ The digest.
  */
  function digest (
    Tr memory _t
  ) internal pure returns (bytes32) {
    uint256 _low = scalar(_t);
    return F.fromHalves(_low, scalar(_t));
  }

  /**
    The grind before a verifier message whose round-by-round error is `numerator
    / 2^128`: the fewest bits that bring it to `2^-125`.

    @param _numerator The error's numerator over `2^128`.

    @return _ The grind's bits; zero when the error is already at most `2^-125`.
  */
  function grindingBits (
    uint256 _numerator
  ) internal pure returns (uint256) {
    uint256 _bitsOutput;
    unchecked {
      if (_numerator <= 1) {
        return 0;
      }
      _numerator -= 1;
      while (_numerator != 0) {
        _numerator >>= 1;
        ++_bitsOutput;
      }
      return _bitsOutput > 3 ? _bitsOutput - 3 : 0;
    }
  }

  /**
    The nonce is absorbed with its own tag, and the step that draws the next
    challenge must leave the third lane of its digest, bytes 16 to 24 as a
    little-endian word, with the low `bits` bits zero. A grind of zero bits is
    nothing: no nonce, no step.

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
      absorb(_t, next(_t));
      step(_t, DS_POW_NONCE);
      _t.ground = challenge(_t);
      _t.grounded = 1;
      uint256 _mask = _bits >= 64 ? F.M64 : (1 << _bits) - 1;
      if (F.swap64(_t.st >> 64) & _mask != 0) {
        revert GrindingNonce();
      }
    }
  }

  /**
    One sumcheck round: the round polynomial of `count` coefficients, its grind,
    its challenge, the next claim. With `equality` the round is `(1 + r) q(0) +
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
      grind(_t, grindingBits(_count - 1 + (_withEquality ? 1 : 0)));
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

