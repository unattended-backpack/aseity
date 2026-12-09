// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Ph } from "../src/verifier/S.sol";
import { IStage } from "../src/verifier/Stage.sol";
import { Verifier } from "../src/verifier/Verifier.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title Planner
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  How a proof is cut into the transactions that verify it: what a sender does
  off chain, here run in the EVM against the deployed stages. Shared by the
  script that sends a verification to a chain and the tests that send one to the
  coordinator.

  @custom:date December 9th, 2026.
*/
abstract contract Planner {

  /**
    One transaction: the units it advances by, and the bytes of the proof they
    read from each end.

    @param units The units the transaction advances by.
    @param front The bytes its units read from the front of the proof.
    @param back The bytes its units read from the back of the proof.
  */
  struct Step {
    uint256 units;
    uint256 front;
    uint256 back;
  }

  /**
    What `plan` carries from one unit to the next.

    @param front The offset of the first byte of the proof still unread.
    @param back The offset just past the last byte of the proof still unread.
    @param count The transactions begun so far.
    @param load The gas the units of the current transaction have used.
    @param largest The most gas one unit has used.
    @param gasUsed The gas all units so far have used.
    @param current The stage of the current transaction.
  */
  struct Run {
    uint256 front;
    uint256 back;
    uint256 count;
    uint256 load;
    uint256 largest;
    uint256 gasUsed;
    IStage current;
  }

  /**
    Where a sender stands in a proof, and the calldata it has sent.

    @param front The offset of the first byte of the proof not yet sent.
    @param back The offset just past the last byte of the proof not yet sent.
    @param widest The calldata of the largest transaction sent, in bytes.
    @param total The calldata of all transactions sent, in bytes.
  */
  struct Cursor {
    uint256 front;
    uint256 back;
    uint256 widest;
    uint256 total;
  }

  /// The largest state a unit returns, with room to spare.
  uint256 internal constant STATE_CAPACITY = 1 << 18;

  /**
    The verifier whose stages run the units and whose coordinator the
    transactions go to.
  */
  Verifier internal verifier;

  /**
    A word of an ABI-encoded state, past its leading offset word: word 0 is the
    phase.

    @param _state The ABI-encoded state.
    @param _index The word's index.

    @return _ The word.
  */
  function word (
    bytes memory _state,
    uint256 _index
  ) internal pure returns (uint256) {
    uint256 _valueOutput;
    assembly ("memory-safe") {
      _valueOutput := mload(add(add(_state, 64), shl(5, _index)))
    }
    return _valueOutput;
  }

  /**
    The units from `initial` to the end, cut into transactions of at most
    `budget` gas by this measure, one stage each: each unit is tried on the
    whole of the proof still unread, which tells how many bytes it reads. `aux`
    goes to every unit: the bytecode of a program known by it, nothing for one
    known by its commitment. Also returns the most gas one unit used and what
    all of them used, by the same measure.

    @param _proof The proof's bytes.
    @param _aux The bytes given to every unit.
    @param _initial The state the first unit starts from.
    @param _budget The most gas a transaction's units may use.

    @return _ The transactions, in order.
    @return _ The most gas one unit used.
    @return _ The gas all units used.
  */
  function plan (
    bytes calldata _proof,
    bytes calldata _aux,
    bytes memory _initial,
    uint256 _budget
  ) external view returns (Step[] memory, uint256, uint256) {
    Step[] memory _stepsOutput;
    uint256 _largestOutput;
    uint256 _gasUsedOutput;
    _stepsOutput = new Step[](1024);
    Run memory _run;
    _run.back = _proof.length;
    bytes memory _state = new bytes(STATE_CAPACITY);
    assembly ("memory-safe") {
      mcopy(_state, _initial, add(mload(_initial), 32))
    }
    uint256 _mark;
    assembly ("memory-safe") {
      _mark := mload(0x40)
    }
    while (word(_state, 0) != Ph.DONE) {
      bytes memory _next =
        unit(_proof, _aux, _state, _run, _stepsOutput, _budget);
      require(
        _next.length <= STATE_CAPACITY, "state outgrew the planner's buffer"
      );

      // The buffer holds the state, and everything a unit allocated is dropped.
      assembly ("memory-safe") {
        mcopy(_state, _next, add(mload(_next), 32))
        mstore(0x40, _mark)
      }
    }
    require(_run.front == _run.back, "the proof was not read to its end");
    uint256 _count = _run.count;
    assembly ("memory-safe") {
      mstore(_stepsOutput, _count)
    }
    _largestOutput = _run.largest;
    _gasUsedOutput = _run.gasUsed;
    return (_stepsOutput, _largestOutput, _gasUsedOutput);
  }

  /**
    Runs one unit on the proof still unread, measures its gas, and adds it to
    the current transaction, or begins a new one when the stage changes or the
    unit would take the transaction over `budget`. Reverts if one unit alone
    uses more than `budget`.

    @param _proof The proof's bytes.
    @param _aux The bytes given to the unit.
    @param _state The state the unit starts from.
    @param _run The planner's progress, updated in place.
    @param _steps The transactions so far, updated in place.
    @param _budget The most gas a transaction's units may use.

    @return _ The state the unit returns.
  */
  function unit (
    bytes calldata _proof,
    bytes calldata _aux,
    bytes memory _state,
    Run memory _run,
    Step[] memory _steps,
    uint256 _budget
  ) private view returns (bytes memory) {
    bytes memory _nextOutput;
    IStage _stage = verifier.stageOf(word(_state, 0));
    uint256 _frontRead;
    uint256 _backRead;
    uint256 _spent = gasleft();
    (_nextOutput, _frontRead, _backRead) = _stage.trial(
      _state, _proof[_run.front:_run.back], _proof[_run.front:_run.back], _aux,
      1
    );
    _spent -= gasleft();
    require(_spent <= _budget, "a unit is over the budget");
    if (_spent > _run.largest) {
      _run.largest = _spent;
    }
    _run.gasUsed += _spent;
    _run.front += _frontRead;
    _run.back -= _backRead;
    if (
      _run.count == 0 || _stage != _run.current || _run.load + _spent > _budget
    ) {
      ++_run.count;
      _run.current = _stage;
      _run.load = 0;
    }
    _run.load += _spent;
    Step memory _step = _steps[_run.count - 1];
    _step.units += 1;
    _step.front += _frontRead;
    _step.back += _backRead;
    return _nextOutput;
  }

  /**
    Each chunk's link: `link_k = keccak256(keccak256(front_k),
    keccak256(back_k), units_k, link_(k+1))`, zero after the last.

    @param _proof The proof's bytes.
    @param _steps The transactions, as `plan` returns them.

    @return _ The links, one per transaction and a zero after the last.
  */
  function links (
    bytes calldata _proof,
    Step[] memory _steps
  ) external pure returns (bytes32[] memory) {
    bytes32[] memory _out = new bytes32[](_steps.length + 1);
    uint256[] memory _fronts = new uint256[](_steps.length);
    uint256[] memory _backs = new uint256[](_steps.length);
    uint256 _front;
    uint256 _back = _proof.length;
    for (uint256 k = 0; k < _steps.length; ++k) {
      (_fronts[k], _backs[k]) = (_front, _back);
      _front += _steps[k].front;
      _back -= _steps[k].back;
    }
    for (uint256 k = _steps.length; k > 0; --k) {
      Step memory _step = _steps[k - 1];
      _out[k - 1] = keccak256(
        abi.encode(
          keccak256(_proof[_fronts[k - 1]:_fronts[k - 1] + _step.front]),
          keccak256(_proof[_backs[k - 1] - _step.back:_backs[k - 1]]),
          _step.units, _out[k]
        )
      );
    }
    return _out;
  }

  /**
    The calldata of an `advance` with nothing in `aux`: the selector, seven
    words of head, then the four byte strings, each a length word and its bytes
    padded to a word.

    @param _state The state's length in bytes.
    @param _front The front slice's length in bytes.
    @param _back The back slice's length in bytes.

    @return _ The calldata's length in bytes.
  */
  function advanceBytes (
    uint256 _state,
    uint256 _front,
    uint256 _back
  ) internal pure returns (uint256) {
    return 4 + 32 * 7 + 32 * 4 + ((_state + 31) & ~uint256(31)) + (
      (_front + 31) & ~uint256(31)
    ) + ((_back + 31) & ~uint256(31));
  }

  /**
    Called before each transaction of `send`: a script broadcasts, a test does
    nothing.
  */
  function beforeTransaction () internal virtual;

  /**
    Send the plan to the coordinator: each transaction's state is what the stage
    returns for the one before, computed here. Returns the most calldata one
    transaction carried, and all of it.

    @param _proof The proof's bytes.
    @param _id The session's id.
    @param _state The state the first transaction starts from.
    @param _steps The transactions, as `plan` returns them.
    @param _link The links, as `links` returns them.

    @return _ The calldata of the largest transaction, in bytes.
    @return _ The calldata of all transactions, in bytes.
  */
  function send (
    bytes calldata _proof,
    bytes32 _id,
    bytes memory _state,
    Step[] memory _steps,
    bytes32[] memory _link
  ) external returns (uint256, uint256) {
    Cursor memory _cursor;
    _cursor.back = _proof.length;
    for (uint256 k = 0; k < _steps.length; ++k) {
      _state = transaction(
        _proof, _id, _state, _steps[k], _link[k + 1], _cursor
      );
    }
    return (_cursor.widest, _cursor.total);
  }

  /**
    `send` for a session a sender may have left part way. `held` is what the
    coordinator holds for the session: `keccak256(keccak256(state_k), link_k)`
    before transaction `k`. The transactions before that one are run here, for
    the state they leave, and not sent. Returns what `send` does and the
    transactions sent.

    @param _proof The proof's bytes.
    @param _id The session's id.
    @param _state The state the first transaction starts from.
    @param _steps The transactions, as `plan` returns them.
    @param _link The links, as `links` returns them.
    @param _held What the coordinator holds for the session.

    @return _ The calldata of the largest transaction sent, in bytes.
    @return _ The calldata of all transactions sent, in bytes.
    @return _ The transactions sent.
  */
  function resume (
    bytes calldata _proof,
    bytes32 _id,
    bytes memory _state,
    Step[] memory _steps,
    bytes32[] memory _link,
    bytes32 _held
  ) external returns (uint256, uint256, uint256) {
    uint256 _widestOutput;
    uint256 _totalOutput;
    uint256 _sentOutput;
    Cursor memory _cursor;
    _cursor.back = _proof.length;
    bool _live;
    for (uint256 k = 0; k < _steps.length; ++k) {
      _live = _live
      || keccak256(abi.encode(keccak256(_state), _link[k])) == _held;
      if (_live) {
        _state = transaction(
          _proof, _id, _state, _steps[k], _link[k + 1], _cursor
        );
        ++_sentOutput;
      } else {
        Step memory _step = _steps[k];
        _state = verifier.stageOf(word(_state, 0)).run(
          _state, _proof[_cursor.front:_cursor.front + _step.front],
          _proof[_cursor.back - _step.back:_cursor.back], "", _step.units
        );
        _cursor.front += _step.front;
        _cursor.back -= _step.back;
      }
    }
    require(_live, "the session is at no transaction of this plan");
    return (_cursor.widest, _cursor.total, _sentOutput);
  }

  /**
    Sends one transaction: computes the state its units leave, records its
    calldata in `cursor`, calls `beforeTransaction`, then has the coordinator
    advance the session by it.

    @param _proof The proof's bytes.
    @param _id The session's id.
    @param _state The state the transaction starts from.
    @param _step The transaction.
    @param _next The link of the transaction after it.
    @param _cursor Where the sender stands, updated in place.

    @return _ The state the transaction's units leave.
  */
  function transaction (
    bytes calldata _proof,
    bytes32 _id,
    bytes memory _state,
    Step memory _step,
    bytes32 _next,
    Cursor memory _cursor
  ) private returns (bytes memory) {
    bytes calldata _front = _proof[_cursor.front:_cursor.front + _step.front];
    bytes calldata _back = _proof[_cursor.back - _step.back:_cursor.back];
    bytes memory _afterwards =
      verifier.stageOf(word(_state, 0)).run(
        _state, _front, _back, "", _step.units
      );
    uint256 _size = advanceBytes(_state.length, _front.length, _back.length);
    if (_size > _cursor.widest) {
      _cursor.widest = _size;
    }
    _cursor.total += _size;
    beforeTransaction();
    verifier.advance(_id, _state, _front, _back, "", _step.units, _next);
    _cursor.front += _step.front;
    _cursor.back -= _step.back;
    return _afterwards;
  }
}

