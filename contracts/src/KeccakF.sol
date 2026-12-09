// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title KeccakF
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Keccak-f[1600] in bytecode. Fusaka's `KECCAK256` computes the whole hash and
  shows none of the state, and leanVM's Fiat-Shamir sponge is a duplex over the
  bare permutation, so the permutation has to be run here. The state is 25
  words, lane `x + 5y` in word `x + 5y`, each lane in its word's low 64 bits.
  Transcribed from `vendor/leanVM/crates/verifier/src/hash.rs`, loops and all:
  nothing is unrolled.

  @custom:date December 9th, 2026.
*/
library KeccakF {

  /// Where lane `i` lands, a byte a lane.
  uint256 private constant PI =
    0x000a14050f10010b15060711020c16170812030d0e1809130400000000000000;

  /// How far lane `i` rotates, a byte a lane.
  uint256 private constant RHO =
    0x00013e1c1b242c063714030a2b1927292d0f150812023d380e00000000000000;

  /// The round constants, four to a word, the first in the high bits.
  uint256 private constant RC0 =
    0x00000000000000010000000000008082800000000000808a8000000080008000;

  /// Round constants 4 through 7.
  uint256 private constant RC1 =
    0x000000000000808b000000008000000180000000800080818000000000008009;

  /// Round constants 8 through 11.
  uint256 private constant RC2 =
    0x000000000000008a00000000000000880000000080008009000000008000000a;

  /// Round constants 12 through 15.
  uint256 private constant RC3 =
    0x000000008000808b800000000000008b80000000000080898000000000008003;

  /// Round constants 16 through 19.
  uint256 private constant RC4 =
    0x80000000000080028000000000000080000000000000800a800000008000000a;

  /// Round constants 20 through 23.
  uint256 private constant RC5 =
    0x8000000080008081800000000000808000000000800000018000000080008008;

  /// The sponge rate in bytes for Keccak-256 (1088 bits, 17 lanes).
  uint256 internal constant RATE = 136;

  /**
    All 24 rounds of Keccak-f[1600] (theta, rho, pi, chi, iota) on the state in
    place.

    @param _a The state: 25 lanes, each in its word's low 64 bits; overwritten
      with the permuted state.
  */
  function permute (
    uint256[25] memory _a
  ) internal pure {
    assembly ("memory-safe") {
      function rotl(v, n) -> r {
        r := and(or(shl(n, v), shr(sub(64, n), v)), 0xFFFFFFFFFFFFFFFF)
      }

      /*
        Scratch past the free memory pointer, which stays where it is: `b` 25
        words, `c` 5, the constants 7.
      */
      let b := mload(0x40)
      let c := add(b, 800)
      let _rc := add(c, 160)
      mstore(_rc, RC0)
      mstore(add(_rc, 32), RC1)
      mstore(add(_rc, 64), RC2)
      mstore(add(_rc, 96), RC3)
      mstore(add(_rc, 128), RC4)
      mstore(add(_rc, 160), RC5)
      mstore(add(_rc, 192), 0)
      for {
        let _round := 0
      } lt(_round, 24) {
        _round := add(_round, 1)
      } {

        // theta
        for {
          let x := 0
        } lt(x, 160) {
          x := add(x, 32)
        } {
          let p := add(_a, x)
          mstore(
            add(c, x),
            xor(
              xor(
                xor(xor(mload(p), mload(add(p, 160))), mload(add(p, 320))),
                mload(add(p, 480))
              ), mload(add(p, 640))
            )
          )
        }
        for {
          let x := 0
        } lt(x, 5) {
          x := add(x, 1)
        } {
          let d :=
            xor(
              mload(add(c, shl(5, mod(add(x, 4), 5)))),
              rotl(mload(add(c, shl(5, mod(add(x, 1), 5)))), 1)
            )
          let p := add(_a, shl(5, x))
          for {
            let y := 0
          } lt(y, 800) {
            y := add(y, 160)
          } {
            let q := add(p, y)
            mstore(q, xor(mload(q), d))
          }
        }

        // rho and pi
        for {
          let i := 0
        } lt(i, 25) {
          i := add(i, 1)
        } {
          mstore(
            add(b, shl(5, byte(i, PI))),
            rotl(mload(add(_a, shl(5, i))), byte(i, RHO))
          )
        }

        // chi
        for {
          let y := 0
        } lt(y, 800) {
          y := add(y, 160)
        } {
          for {
            let x := 0
          } lt(x, 5) {
            x := add(x, 1)
          } {
            let _row := add(b, y)
            mstore(
              add(add(_a, y), shl(5, x)),
              xor(
                mload(add(_row, shl(5, x))),
                and(
                  not(mload(add(_row, shl(5, mod(add(x, 1), 5))))),
                  mload(add(_row, shl(5, mod(add(x, 2), 5))))
                )
              )
            )
          }
        }

        // iota
        mstore(_a, xor(mload(_a), shr(192, mload(add(_rc, shl(3, _round))))))
      }
    }
  }

  /**
    A 64-bit word with its bytes reversed: how a lane travels in a message or a
    digest.

    @param _v The word; only its low 64 bits are read.

    @return _ The 64-bit byte reversal of `v`.
  */
  function swap64 (
    uint256 _v
  ) internal pure returns (uint256) {
    uint256 _rOutput;
    assembly ("memory-safe") {
      _v := or(
        shl(8, and(_v, 0x00FF00FF00FF00FF)), and(
          shr(8, _v), 0x00FF00FF00FF00FF
        )
      )
      _v := or(
        shl(16, and(_v, 0x0000FFFF0000FFFF)),
        and(shr(16, _v), 0x0000FFFF0000FFFF)
      )
      _rOutput := and(or(shl(32, _v), shr(32, _v)), 0xFFFFFFFFFFFFFFFF)
    }
    return _rOutput;
  }

  /**
    Keccak-256 built on `permute`, as `hash.rs`'s `keccak_hash` builds it.
    Nothing calls this but the test that holds it equal to the `KECCAK256`
    opcode, which is what ties `permute` to the standard.

    @param _data The message to hash.

    @return _ The Keccak-256 digest of `data`.
  */
  function hash (
    bytes memory _data
  ) internal pure returns (bytes32) {
    uint256[25] memory _state;
    uint256 _blocks = _data.length / RATE + 1;
    bytes memory _padded = new bytes(_blocks * RATE);
    for (uint256 i = 0; i < _data.length; ++i) {
      _padded[i] = _data[i];
    }
    _padded[_data.length] = bytes1(uint8(_padded[_data.length]) ^ 0x01);
    _padded[_padded.length - 1] = bytes1(
      uint8(_padded[_padded.length - 1]) ^ 0x80
    );
    for (uint256 k = 0; k < _blocks; ++k) {
      for (uint256 _lane = 0; _lane < RATE / 8; ++_lane) {
        uint256 _word;
        uint256 _at = k * RATE + 8 * _lane;
        assembly ("memory-safe") {
          _word := shr(192, mload(add(add(_padded, 32), _at)))
        }
        _state[_lane] ^= swap64(_word);
      }
      permute(_state);
    }
    uint256 _out =
      swap64(_state[0]) << 192 | swap64(_state[1]) << 128 | swap64(_state[2])
       << 64 | swap64(_state[3]);
    return bytes32(_out);
  }
}

