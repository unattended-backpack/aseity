// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Ph } from "../src/verifier/S.sol";
import { IStage } from "../src/verifier/Stage.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier } from "../src/verifier/Verifier.sol";
import { Script, console } from "forge-std/Script.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title FirstLight
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  Phase 1's exit: deploy the verifier, register a guest, cut one of its proofs
  into transactions under the gas cap, pin the chunks, and send them.

  FIXTURE names the proof (default `preimage.rate4`), BUDGET the gas a
  transaction's units may use by the planner's measure (default 12,000,000).

  @custom:date December 9th, 2026.
*/
contract FirstLight is
  Script {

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
    @param current The stage of the current transaction.
  */
  struct Run {
    uint256 front;
    uint256 back;
    uint256 count;
    uint256 load;
    IStage current;
  }

  /// Where phase 0 left the proofs and the guests' bytecode, from `contracts/`.
  string constant PHASE0 = "../artifacts/phase0/";

  /**
    Where phase 1 left each proof's description (`public_input`, `guest`, `iv`),
    from `contracts/`.
  */
  string constant PHASE1 = "../artifacts/phase1/";

  /// The largest state a unit returns, with room to spare.
  uint256 constant STATE_CAPACITY = 1 << 18;

  /// The verifier this script deploys.
  Verifier verifier;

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
  ) private pure returns (uint256) {
    uint256 _valueOutput;
    assembly ("memory-safe") {
      _valueOutput := mload(add(add(_state, 64), shl(5, _index)))
    }
    return _valueOutput;
  }

  /**
    The units, cut into transactions of at most `budget` gas, one stage each:
    each unit is tried on the whole of the proof still unread, which tells how
    many bytes it reads.

    @param _proof The proof's bytes.
    @param _bytecode The guest's bytecode, given to every unit.
    @param _initial The state the first unit starts from.
    @param _budget The most gas a transaction's units may use.

    @return _ The transactions, in order.
  */
  function plan (
    bytes calldata _proof,
    bytes calldata _bytecode,
    bytes memory _initial,
    uint256 _budget
  ) external view returns (Step[] memory) {
    Step[] memory _stepsOutput;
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
        unit(_proof, _bytecode, _state, _run, _stepsOutput, _budget);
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
    return _stepsOutput;
  }

  /**
    Runs one unit on the proof still unread, measures its gas, and adds it to
    the current transaction, or begins a new one when the stage changes or the
    unit would take the transaction over `budget`. Reverts if one unit alone
    uses more than `budget`.

    @param _proof The proof's bytes.
    @param _bytecode The guest's bytecode, given to the unit.
    @param _state The state the unit starts from.
    @param _run The planner's progress, updated in place.
    @param _steps The transactions so far, updated in place.
    @param _budget The most gas a transaction's units may use.

    @return _ The state the unit returns.
  */
  function unit (
    bytes calldata _proof,
    bytes calldata _bytecode,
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
      _state, _proof[_run.front:_run.back], _proof[_run.front:_run.back],
      _bytecode, 1
    );
    _spent -= gasleft();
    require(_spent <= _budget, "a unit is over the budget");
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
    Send the plan: each transaction's state is what the stage returns for the
    one before, computed here. Only the last transaction carries the bytecode in
    `aux`.

    @param _proof The proof's bytes.
    @param _bytecode The guest's bytecode.
    @param _id The session's id.
    @param _state The state the first transaction starts from.
    @param _steps The transactions, as `plan` returns them.
    @param _link The links, as `links` returns them.
  */
  function send (
    bytes calldata _proof,
    bytes calldata _bytecode,
    bytes32 _id,
    bytes memory _state,
    Step[] memory _steps,
    bytes32[] memory _link
  ) external {
    uint256 _front;
    uint256 _back = _proof.length;
    for (uint256 k = 0; k < _steps.length; ++k) {
      bytes calldata _frontSlice = _proof[_front:_front + _steps[k].front];
      bytes calldata _backSlice = _proof[_back - _steps[k].back:_back];
      bytes memory _aux = k + 1 == _steps.length ? _bytecode : bytes("");
      bytes memory _next =
        verifier.stageOf(word(_state, 0)).run(
          _state, _frontSlice, _backSlice, _aux, _steps[k].units
        );
      vm.broadcast();
      verifier.advance(
        _id, _state, _frontSlice, _backSlice, _aux, _steps[k].units,
        _link[k + 1]
      );
      _state = _next;
      _front += _steps[k].front;
      _back -= _steps[k].back;
    }
  }

  /**
    Deploys the verifier, registers the guest and checks its IV against the Rust
    one, plans and pins the proof's chunks, opens the session, sends it, checks
    the proof verified, and logs the verifier, the IV, the public input and the
    first link.
  */
  function run () external {
    string memory _name = vm.envOr("FIXTURE", string("preimage.rate4"));
    uint256 _budget = vm.envOr("BUDGET", uint256(12_000_000));
    string memory _json = vm.readFile(string.concat(PHASE1, _name, ".json"));
    bytes32 _publicInput = vm.parseJsonBytes32(_json, ".public_input");
    bytes memory _proof =
      vm.readFileBinary(string.concat(PHASE0, _name, ".proof"));
    bytes memory _bytecode =
      vm.readFileBinary(
        string.concat(PHASE0, vm.parseJsonString(_json, ".guest"), ".bytecode")
      );
    vm.startBroadcast();
    verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );
    bytes32 _iv = verifier.register(_bytecode);
    vm.stopBroadcast();
    require(
      _iv == vm.parseJsonBytes32(_json, ".iv"),
      "the registered IV is not the Rust one"
    );
    bytes memory _initial = verifier.initialState(_iv, _publicInput);
    Step[] memory _steps = this.plan(_proof, _bytecode, _initial, _budget);
    bytes32[] memory _link = this.links(_proof, _steps);
    vm.broadcast();
    bytes32 _id = verifier.open(_iv, _publicInput, _link[0]);
    this.send(_proof, _bytecode, _id, _initial, _steps, _link);
    require(
      verifier.verified(_iv, _publicInput, _link[0]), "the proof did not verify"
    );
    console.log("verifier", address(verifier));
    console.log(
      "proof %s: %d bytes in %d transactions", _name, _proof.length,
      _steps.length
    );
    console.log("iv");
    console.logBytes32(_iv);
    console.log("public input");
    console.logBytes32(_publicInput);
    console.log("link");
    console.logBytes32(_link[0]);
  }
}

