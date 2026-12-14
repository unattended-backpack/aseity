// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { State, Ph, Hd } from "./S.sol";
import { T } from "./T.sol";

/// The slices sent with a state are not the bytes its units read: too many.
error SliceNotConsumed ();

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Init
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Builds the encoded `State` a verification starts from.

  @custom:date December 9th, 2026.
*/
library Init {

  /**
    The state a verification starts from: the program's Fiat-Shamir IV and log
    size, and the public input.

    @param _iv The program's Fiat-Shamir IV.
    @param _logBytecode The program's log size in instructions.
    @param _publicInput The public input.

    @return _ The encoded `State`, at `Ph.ANNOUNCE`.
  */
  function state (
    bytes32 _iv,
    uint256 _logBytecode,
    bytes32 _publicInput
  ) internal pure returns (bytes memory) {
    State memory s;
    s.phase = Ph.ANNOUNCE;
    s.sponge = new uint256[](T.SPONGE_WORDS);
    s.head = new uint256[](Hd.WORDS);
    s.head[Hd.IV] = uint256(_iv);
    s.head[Hd.PUBLIC_INPUT] = uint256(_publicInput);
    s.head[Hd.LOG_BYTECODE] = _logBytecode;
    return abi.encode(s);
  }

  /**
    The state a verification starts from for a program known by a commitment to
    its stacked bytecode, `root` at rate `2^-logInvRate`. `claim` is the
    caller's claim on the stacked bytecode, its point then its value.

    @param _iv The program's Fiat-Shamir IV.
    @param _logBytecode The program's log size in instructions.
    @param _root The root of the commitment to the program's stacked bytecode.
    @param _logInvRate The commitment's log inverse rate.
    @param _publicInput The public input.
    @param _claim The caller's claim on the stacked bytecode: its point, then
      its value.

    @return _ The encoded `State`, at `Ph.ANNOUNCE`, with the claim in `defer`.
  */
  function committed (
    bytes32 _iv,
    uint256 _logBytecode,
    bytes32 _root,
    uint256 _logInvRate,
    bytes32 _publicInput,
    uint256[] memory _claim
  ) internal pure returns (bytes memory) {
    State memory s;
    s.phase = Ph.ANNOUNCE;
    s.sponge = new uint256[](T.SPONGE_WORDS);
    s.head = new uint256[](Hd.WORDS);
    s.head[Hd.IV] = uint256(_iv);
    s.head[Hd.PUBLIC_INPUT] = uint256(_publicInput);
    s.head[Hd.LOG_BYTECODE] = _logBytecode;
    s.head[Hd.PROGRAM_ROOT] = uint256(_root);
    s.head[Hd.PROGRAM_RATE] = _logInvRate;
    s.defer = _claim;
    return abi.encode(s);
  }

  /**
    The state session 2 of a posted batch starts from (`docs/posted-batches.md`,
    "Verdicts"): an opening of the commitment to the program's stacked bytecode
    at two points, in a transcript of its own seeded with the program's IV and
    the node's public input. `bus` is the point the node's own bus leaves its
    claim at (session 1's `zeta`, low coordinates first, then its slot point);
    `claim` is the deferred claim, its point then its value. The opening sends
    both claims' values; the session holds the points to these.

    @param _iv The program's Fiat-Shamir IV.
    @param _logBytecode The program's log size in instructions.
    @param _root The root of the commitment to the program's stacked bytecode.
    @param _logInvRate The commitment's log inverse rate.
    @param _publicInput The node's public input.
    @param _bus The bus's point: `logBytecode` coordinates, then the slot's.
    @param _claim The deferred claim: its point, then its value.

    @return _ The encoded `State`, at `Ph.PROGRAM`.
  */
  function opening (
    bytes32 _iv,
    uint256 _logBytecode,
    bytes32 _root,
    uint256 _logInvRate,
    bytes32 _publicInput,
    uint256[] memory _bus,
    uint256[] memory _claim
  ) internal pure returns (bytes memory) {
    State memory s;
    s.phase = Ph.PROGRAM;
    s.sponge = new uint256[](T.SPONGE_WORDS);
    s.head = new uint256[](Hd.WORDS);
    s.head[Hd.IV] = uint256(_iv);
    s.head[Hd.PUBLIC_INPUT] = uint256(_publicInput);
    s.head[Hd.LOG_BYTECODE] = _logBytecode;
    s.head[Hd.PROGRAM_ROOT] = uint256(_root);
    s.head[Hd.PROGRAM_RATE] = _logInvRate;
    s.head[Hd.FRESH] = 1;
    s.zeta = new uint256[](_logBytecode);
    s.bslot = new uint256[](_bus.length - _logBytecode);
    for (uint256 k = 0; k < _bus.length; ++k) {
      if (k < _logBytecode) {
        s.zeta[k] = _bus[k];
      } else {
        s.bslot[k - _logBytecode] = _bus[k];
      }
    }
    s.defer = _claim;
    return abi.encode(s);
  }
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title IStage
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A stage of the verifier: runs some units on an encoded `State` and two slices
  of the proof.

  @custom:date December 9th, 2026.
*/
interface IStage {

  /**
    Run `units` units of the verifier from `state`, reading `front` forward and
    `back` from its end, both to their last byte. Returns the state the next
    unit starts from. `aux` is data a unit checks by itself.

    @param _state The encoded `State` to start from.
    @param _front The proof's bytes read forward, from the front.
    @param _back The proof's bytes read backward, from the end.
    @param _aux Data a unit checks by itself (the stacked bytecode, for
      `Ph.BYTECODE`).
    @param _units How many units to run.

    @return _ The encoded `State` the next unit starts from.
  */
  function run (
    bytes calldata _state,
    bytes calldata _front,
    bytes calldata _back,
    bytes calldata _aux,
    uint256 _units
  ) external pure returns (bytes memory);

  /**
    For whoever plans the transactions: the same units, on slices that may run
    past what they read, and how many bytes of each they read. Give both the
    whole of the proof still unread.

    @param _state The encoded `State` to start from.
    @param _front The unread proof, read forward, from the front.
    @param _back The unread proof, read backward, from the end.
    @param _aux Data a unit checks by itself.
    @param _units How many units to run.

    @return _ The encoded `State` the next unit starts from.
    @return _ How many bytes of `front` the units read.
    @return _ How many bytes of `back` the units read.
  */
  function trial (
    bytes calldata _state,
    bytes calldata _front,
    bytes calldata _back,
    bytes calldata _aux,
    uint256 _units
  ) external pure returns (bytes memory, uint256, uint256);
}

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Stage
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  A stage: the units of one part of the verifier, and nothing else. It holds no
  storage and reads no context.

  @custom:date December 9th, 2026.
*/
abstract contract Stage is
  IStage {

  /**
    Runs `units` units, then reverts with `SliceNotConsumed` unless both slices
    were read to their ends.

    @param _state The encoded `State` to start from.
    @param _front The proof's bytes read forward, from the front.
    @param _back The proof's bytes read backward, from the end.
    @param _aux Data a unit checks by itself.
    @param _units How many units to run.

    @return _ The encoded `State` the next unit starts from.
  */
  function run (
    bytes calldata _state,
    bytes calldata _front,
    bytes calldata _back,
    bytes calldata _aux,
    uint256 _units
  ) external pure returns (bytes memory) {
    (State memory s, T.Tr memory t) = exec(_state, _front, _back, _aux, _units);
    if (!T.consumed(t)) {
      revert SliceNotConsumed();
    }
    return abi.encode(s);
  }

  /**
    Runs `units` units and counts the bytes they read; slices may run past what
    they read.

    @param _state The encoded `State` to start from.
    @param _front The unread proof, read forward, from the front.
    @param _back The unread proof, read backward, from the end.
    @param _aux Data a unit checks by itself.
    @param _units How many units to run.

    @return _ The encoded `State` the next unit starts from.
    @return _ How many bytes of `front` the units read.
    @return _ How many bytes of `back` the units read.
  */
  function trial (
    bytes calldata _state,
    bytes calldata _front,
    bytes calldata _back,
    bytes calldata _aux,
    uint256 _units
  ) external pure returns (bytes memory, uint256, uint256) {
    (State memory s, T.Tr memory t) = exec(_state, _front, _back, _aux, _units);
    return (abi.encode(s), _front.length - (t.fe - t.fp),
    _back.length - (t.bp - t.bs));
  }

  /**
    Decodes the state, loads its sponge over the two slices, runs `units` units,
    and stores the sponge back.

    @param _state The encoded `State` to start from.
    @param _front The proof's bytes read forward, from the front.
    @param _back The proof's bytes read backward, from the end.
    @param _aux Data a unit checks by itself.
    @param _units How many units to run.

    @return _ The state after the units, its sponge stored.
    @return _ The transcript, its cursors where the units left them.
  */
  function exec (
    bytes calldata _state,
    bytes calldata _front,
    bytes calldata _back,
    bytes calldata _aux,
    uint256 _units
  ) private pure returns (State memory, T.Tr memory) {
    State memory _sOutput;
    T.Tr memory _tOutput;
    _sOutput = abi.decode(_state, (State));
    T.load(_tOutput, _sOutput.sponge, _front, _back);
    for (uint256 _unit = 0; _unit < _units; ++_unit) {
      step(_sOutput, _tOutput, _aux);
    }
    _sOutput.sponge = T.store(_tOutput);
    return (_sOutput, _tOutput);
  }

  /**
    One unit, the one `s.phase` names; it leaves in `s.phase` the unit to run
    next.

    @param _s The state; the unit updates it in place.
    @param _t The transcript over the two slices.
    @param _aux Data a unit checks by itself.
  */
  function step (
    State memory _s,
    T.Tr memory _t,
    bytes calldata _aux
  ) internal pure virtual;
}

