// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Tables } from "../src/generated/Tables.sol";
import { GkrLayer, BusCountZero, BytecodeValue, WhirFinalQuery, WhirTerminal,
KeccakProduct, KeccakLayer, KeccakOpening,
BytecodeShape, ProgramRoot, ProgramClaim } from "../src/verifier/Errors.sol";
import { F } from "../src/verifier/F.sol";
import { State, Ph, Hd } from "../src/verifier/S.sol";
import { IStage, Init, SliceNotConsumed } from "../src/verifier/Stage.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd, WrongBytecode } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier, Program, WrongSession, SessionExists, UnknownProgram,
ChunksMismatch } from "../src/verifier/Verifier.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title StagedTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The staged verifier against the Rust one (`crates/portgen` writes the
  fixtures).

  - A unit at a time: after every unit the sponge must stand where the Rust
  verifier's stood after as many permutations. - Mutated proofs: each must be
  rejected with the error the Rust verifier reports for it. - Sessions: the
  proof cut into transactions under the gas cap, its chunks pinned, verified
  through the coordinator, and the ways of cheating a session refused.

  @custom:date December 9th, 2026.
*/
contract StagedTest is
  Test {

  /**
    The word weights the Keccak stage holds at the end of `State.x`: the first
    claim's output words', then the input words'.
  */
  uint256 internal constant WEIGHTS =
    Tables.OUTPUT_WORDS + Tables.INPUT_WORDS;

  /**
    A proof's fixture, as `crates/portgen` writes it: the program, the public
    input, and the Rust verifier's trace of the sponge.

    @param iv The program's IV, which `register` returns for its bytecode.
    @param publicInput The public input the proof is for.
    @param wrongPublicInput A public input the proof is not for.
    @param logBytecode The base-2 logarithm of the program's length in
      instructions.
    @param lanes Word 0 of the sponge after each of the Rust verifier's
      permutations, in order.
    @param stage The Rust verifier's stage at each of those permutations, for
      the log when the trace parts.
    @param root For a program known by its commitment (a root of the proof
      tree): the commitment and the claim the caller hands the program opening.
      A zero root is a program known by its bytecode.
    @param programRate The base-2 logarithm of the inverse rate the commitment
      is read at.
    @param claim The claim: a point of the stacked bytecode and its value.
  */
  struct Fixture {
    bytes32 iv;
    bytes32 publicInput;
    bytes32 wrongPublicInput;
    uint256 logBytecode;
    bytes32[] lanes;
    string[] stage;
    bytes32 root;
    uint256 programRate;
    uint256[] claim;
  }

  /**
    One transaction of a plan: its units, and the bytes of each slice they read.

    @param units How many units the transaction runs.
    @param front How many bytes the units read from the front of the proof.
    @param back How many bytes the units read from the back of the proof.
  */
  struct Step {
    uint256 units;
    uint256 front;
    uint256 back;
  }

  /**
    What `drive` keeps count of.

    @param front The front cursor: the bytes read so far from the proof's start.
    @param back The back cursor: where the bytes still unread end.
    @param units The units run so far.
    @param gasUsed The gas the units have used, in all.
    @param largest The gas of the costliest unit.
    @param largestPhase The phase of the costliest unit.
    @param count The transactions planned so far.
    @param load The gas the units of the current transaction have used.
    @param current The stage of the current transaction.
  */
  struct Run {
    uint256 front;
    uint256 back;
    uint256 units;
    uint256 gasUsed;
    uint256 largest;
    uint256 largestPhase;
    uint256 count;
    uint256 load;
    IStage current;
  }

  /// Where the Rust side writes the proofs and the guests' bytecode.
  string constant PHASE0 = "../artifacts/phase0/";

  /// Where `crates/portgen` writes the fixtures for the proofs in `PHASE0`.
  string constant PHASE1 = "../artifacts/phase1/";

  /// The larger proofs of `test_trace_capacity`, fixtures and proofs together.
  string constant CAPACITY = "../artifacts/capacity/";

  /// The roots of the proof tree, fixtures and proofs together.
  string constant TREE_DIR = "../artifacts/tree/";

  /// The largest state a unit returns, with room to spare.
  uint256 constant STATE_CAPACITY = 1 << 18;

  /// EIP-7825.
  uint256 constant TX_GAS_CAP = 16_777_216;

  /// The largest transaction reth's pool accepts, in bytes.
  uint256 constant POOL_TX_BYTES = 131_072;

  /**
    What a transaction's units may use by the planner's measure, which leaves
    room for the transaction's intrinsic gas and the coordinator's hashing.
  */
  uint256 constant BUDGET = 12_000_000;

  /// The verifier under test, with its six stages.
  Verifier verifier;

  /**
    The state each session's next transaction starts from, as the test keeps it.

    @custom:param _session The session's id.

    @custom:return The state its next transaction starts from.
  */
  mapping (
    bytes32 _session => bytes _state
  ) stateOf;

  /// Deploys the six stages and the verifier over them.
  function setUp () public {
    verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );
  }

  /**
    Word `index` of the ABI-encoded `State`, counted from the struct's start:
    word 0 is the phase, word 1 the counter.

    @param _state The ABI-encoded `State`.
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
    Word `index` of the state's sponge: the struct's fourth field, an array.

    @param _state The ABI-encoded `State`.
    @param _index The word's index in the sponge.

    @return _ The word.
  */
  function sponge (
    bytes memory _state,
    uint256 _index
  ) private pure returns (uint256) {
    uint256 _valueOutput;
    assembly ("memory-safe") {
      let s := add(_state, 64)
      _valueOutput := mload(
        add(add(add(s, mload(add(s, 96))), 32), shl(5, _index))
      )
    }
    return _valueOutput;
  }

  /**
    A fixture from `PHASE1` with its proof and bytecode from `PHASE0`.

    @param _name The fixture's name, such as `preimage.rate4`.

    @return _ The fixture, its JSON, the proof, and the guest's bytecode.
  */
  function load (
    string memory _name
  ) private view returns (
    Fixture memory, string memory, bytes memory, bytes memory
  ) {
    return loadFrom(PHASE1, PHASE0, _name);
  }

  /**
    A fixture, its proof, and its guest's bytecode, from the given directories.
    Leaves `root` zero: a program known by its bytecode.

    @param _fixtures The directory of the fixture's JSON.
    @param _proofs The directory of the proof and the bytecode.
    @param _name The fixture's name.

    @return _ The fixture, its JSON, the proof, and the guest's bytecode.
  */
  function loadFrom (
    string memory _fixtures,
    string memory _proofs,
    string memory _name
  ) private view returns (
    Fixture memory, string memory, bytes memory, bytes memory
  ) {
    Fixture memory _fOutput;
    string memory _jsonOutput;
    bytes memory _proofOutput;
    bytes memory _bytecodeOutput;
    _jsonOutput = vm.readFile(string.concat(_fixtures, _name, ".json"));
    _fOutput.iv = vm.parseJsonBytes32(_jsonOutput, ".iv");
    _fOutput.publicInput = vm.parseJsonBytes32(_jsonOutput, ".public_input");
    _fOutput.wrongPublicInput = vm.parseJsonBytes32(
      _jsonOutput, ".wrong_public_input"
    );
    _fOutput.logBytecode = vm.parseJsonUint(_jsonOutput, ".log_bytecode");
    _fOutput.lanes = vm.parseJsonBytes32Array(_jsonOutput, ".perm_lanes");
    _fOutput.stage = vm.parseJsonStringArray(_jsonOutput, ".perm_stage");
    _proofOutput = vm.readFileBinary(string.concat(_proofs, _name, ".proof"));
    _bytecodeOutput = vm.readFileBinary(
      string.concat(
        _proofs, vm.parseJsonString(_jsonOutput, ".guest"), ".bytecode"
      )
    );
    return (_fOutput, _jsonOutput, _proofOutput, _bytecodeOutput);
  }

  /**
    Run the proof a unit at a time, each on the whole of the proof still unread,
    to the last unit. With `check`, hold the sponge to the Rust verifier's
    trace. Returns the units cut into transactions of at most `BUDGET` gas, one
    stage each.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, or empty for a program known by its
      commitment.
    @param _f The fixture.
    @param _publicInput The public input to verify against.
    @param _check Whether to hold the sponge to the Rust verifier's trace.

    @return _ The plan's transactions, the units run, the gas they used, and the
      gas of the costliest.
  */
  function drive (
    bytes calldata _proof,
    bytes calldata _bytecode,
    Fixture memory _f,
    bytes32 _publicInput,
    bool _check
  ) external view returns (Step[] memory, uint256, uint256, uint256) {
    return driveUntil(_proof, _bytecode, _f, _publicInput, _check, Ph.DONE);
  }

  /**
    `drive`, stopping before the first unit of phase `stop`.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, or empty for a program known by its
      commitment.
    @param _f The fixture.
    @param _publicInput The public input to verify against.
    @param _check Whether to hold the sponge to the Rust verifier's trace.
    @param _stop The phase to stop before; `Ph.DONE` runs to the end.

    @return _ The plan's transactions, the units run, the gas they used, and the
      gas of the costliest.
  */
  function driveUntil (
    bytes calldata _proof,
    bytes calldata _bytecode,
    Fixture memory _f,
    bytes32 _publicInput,
    bool _check,
    uint256 _stop
  ) public view returns (Step[] memory, uint256, uint256, uint256) {
    Step[] memory _stepsOutput;
    uint256 _unitsOutput;
    uint256 _gasUsedOutput;
    uint256 _largestOutput;
    _stepsOutput = new Step[](512);
    Run memory _run;
    _run.back = _proof.length;
    bytes memory _state = new bytes(STATE_CAPACITY);
    {
      bytes memory _initial =
        _f.root == 0 ? Init.state(_f.iv, _f.logBytecode, _publicInput) :
        Init.committed(
          _f.iv, _f.logBytecode, _f.root, _f.programRate, _publicInput, _f.claim
        );
      assembly ("memory-safe") {
        mcopy(_state, _initial, add(mload(_initial), 32))
      }
    }
    uint256 _mark;
    assembly ("memory-safe") {
      _mark := mload(0x40)
    }
    while (word(_state, 0) != _stop) {
      bytes memory _next =
        unit(_proof, _bytecode, _f, _check, _state, _run, _stepsOutput);
      require(
        _next.length <= STATE_CAPACITY, "state outgrew the test's buffer"
      );

      /*
        The buffer holds the state, and everything a unit allocated is dropped:
        nothing above `mark` is read again. The compiler's own memory sits below
        the first free pointer, out of reach of this.
      */
      assembly ("memory-safe") {
        mcopy(_state, _next, add(mload(_next), 32))
        mstore(0x40, _mark)
      }
    }

    // A run stopped before the program opening has the opening's bytes left.
    if (_stop != Ph.PROGRAM) {
      require(_run.front == _run.back, "the proof was not read to its end");
      if (_check) {
        require(
          sponge(_state, 8) == _f.lanes.length,
          "fewer steps than the Rust verifier's"
        );
      }
    }
    uint256 _count = _run.count;
    assembly ("memory-safe") {
      mstore(_stepsOutput, _count)
    }
    if (_check) {
      console.log(
        "largest unit: phase %d, %d gas", _run.largestPhase, _run.largest
      );
    }
    return (_stepsOutput, _run.units, _run.gasUsed, _run.largest);
  }

  /**
    Run one unit by `trial` on the whole of the proof still unread, advance the
    cursors, and add it to the plan: it opens a new transaction at a change of
    stage or when it would take the current one past `BUDGET`. With `check`,
    revert where the sponge leaves the Rust verifier's trace.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, or empty.
    @param _f The fixture, for its trace.
    @param _check Whether to hold the sponge to the Rust verifier's trace.
    @param _state The state the unit starts from.
    @param _run The run's counts, updated in place.
    @param _steps The plan, its current transaction updated in place.

    @return _ The state the next unit starts from.
  */
  function unit (
    bytes calldata _proof,
    bytes calldata _bytecode,
    Fixture memory _f,
    bool _check,
    bytes memory _state,
    Run memory _run,
    Step[] memory _steps
  ) private view returns (bytes memory) {
    bytes memory _nextOutput;
    uint256 _phase = word(_state, 0);
    IStage _stage = verifier.stageOf(_phase);
    uint256 _frontRead;
    uint256 _backRead;
    uint256 _spent = gasleft();
    (_nextOutput, _frontRead, _backRead) = _stage.trial(
      _state, _proof[_run.front:_run.back], _proof[_run.front:_run.back],
      _bytecode, 1
    );
    _spent -= gasleft();
    _run.gasUsed += _spent;
    if (_spent > _run.largest) {
      (_run.largest, _run.largestPhase) = (_spent, _phase);
    }
    ++_run.units;
    _run.front += _frontRead;
    _run.back -= _backRead;
    if (
      _run.count == 0 || _stage != _run.current || _run.load + _spent > BUDGET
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
    if (_check) {
      uint256 _perms = sponge(_nextOutput, 8);
      bytes32 _lanes = bytes32(sponge(_nextOutput, 0));
      if (_lanes != _f.lanes[_perms - 1]) {
        console.log(
          "unit %d, phase %d, counter %d", _run.units, _phase, word(_state, 1)
        );
        console.log(
          "  after %d permutations, in Rust's stage: %s", _perms,
          _f.stage[_perms - 1]
        );
        console.log("  front %d, back %d", _run.front, _run.back);
        revert("the sponge left the Rust verifier's trace");
      }
    }
    return _nextOutput;
  }

  /**
    `preimage` at inverse rate 2^4, a unit at a time on the Rust verifier's
    trace.
  */
  function test_trace_preimage_rate4 () public view {
    (Fixture memory f, , bytes memory _proof, bytes memory _bytecode) = load(
      "preimage.rate4"
    );
    (Step[] memory _steps, uint256 _units, uint256 _gasUsed, uint256 _largest)
     = this.drive(_proof, _bytecode, f, f.publicInput, true);
    console.log(
      "%d units, %d gas, largest unit %d", _units, _gasUsed, _largest
    );
    console.log("%d transactions planned", _steps.length);
  }

  /**
    `preimage` at inverse rate 2^1, a unit at a time on the Rust verifier's
    trace.
  */
  function test_trace_preimage_rate1 () public view {
    (Fixture memory f, , bytes memory _proof, bytes memory _bytecode) = load(
      "preimage.rate1"
    );
    (Step[] memory _steps, uint256 _units, uint256 _gasUsed, uint256 _largest)
     = this.drive(_proof, _bytecode, f, f.publicInput, true);
    console.log(
      "%d units, %d gas, largest unit %d", _units, _gasUsed, _largest
    );
    console.log("%d transactions planned", _steps.length);
  }

  /**
    `hashchain4096` at inverse rate 2^4, a unit at a time on the Rust verifier's
    trace.
  */
  function test_trace_hashchain_rate4 () public view {
    (Fixture memory f, , bytes memory _proof, bytes memory _bytecode) = load(
      "hashchain4096.rate4"
    );
    (Step[] memory _steps, uint256 _units, uint256 _gasUsed, uint256 _largest)
     = this.drive(_proof, _bytecode, f, f.publicInput, true);
    console.log(
      "%d units, %d gas, largest unit %d", _units, _gasUsed, _largest
    );
    console.log("%d transactions planned", _steps.length);
  }

  /**
    Larger proofs, to see how the gas and the largest unit grow with the run:
    the fixtures `CAPACITY` names, comma separated, in `artifacts/capacity/`
    (`measure capacity`, then `portgen fixture`). Without it, nothing.
  */
  function test_trace_capacity () public view {
    string memory _names = vm.envOr("CAPACITY", string(""));
    if (bytes(_names).length == 0) {
      return;
    }
    string[] memory _list = vm.split(_names, ",");
    for (uint256 k = 0; k < _list.length; ++k) {
      (Fixture memory f, , bytes memory _proof, bytes memory _bytecode) =
      loadFrom(
        CAPACITY, CAPACITY, _list[k]
      );
      console.log("%s, proof %d bytes", _list[k], _proof.length);
      (Step[] memory _steps, uint256 _units, uint256 _gasUsed, uint256 _largest)
       = this.drive(_proof, _bytecode, f, f.publicInput, true);
      console.log(
        "  %d units, %d gas, largest unit %d", _units, _gasUsed, _largest
      );
      console.log(
        "  %d transactions planned, %d permutations", _steps.length,
        f.lanes.length
      );
    }
  }

  /**
    A root of the proof tree, up to the unit that would pass over its bytecode:
    the tree's guest is 2^18 instructions, and that pass is what the program
    commitment replaces. Set `TREE` to the fixture names.
  */
  function test_trace_tree () public view {
    string memory _names = vm.envOr("TREE", string(""));
    if (bytes(_names).length == 0) {
      return;
    }
    string[] memory _list = vm.split(_names, ",");
    for (uint256 k = 0; k < _list.length; ++k) {
      Fixture memory f;
      {
        string memory _json =
          vm.readFile(string.concat(TREE_DIR, _list[k], ".json"));
        f.iv = vm.parseJsonBytes32(_json, ".iv");
        f.publicInput = vm.parseJsonBytes32(_json, ".public_input");
        f.logBytecode = vm.parseJsonUint(_json, ".log_bytecode");
        f.lanes = vm.parseJsonBytes32Array(_json, ".perm_lanes");
        f.stage = vm.parseJsonStringArray(_json, ".perm_stage");
      }
      bytes memory _proof =
        vm.readFileBinary(string.concat(TREE_DIR, _list[k], ".proof"));
      console.log(
        "%s, proof %d bytes, program 2^%d", _list[k], _proof.length,
        f.logBytecode
      );
      (Step[] memory _steps, uint256 _units, uint256 _gasUsed, uint256 _largest)
       = this.driveUntil(_proof, "", f, f.publicInput, true, Ph.BYTECODE);
      console.log(
        "  %d units, %d gas, largest unit %d", _units, _gasUsed, _largest
      );
      console.log(
        "  %d transactions planned, %d permutations", _steps.length,
        f.lanes.length
      );
    }
  }

  /**
    The `Program` the verifier knows the fixture's program as.

    @param _f The fixture.

    @return _ The program.
  */
  function program (
    Fixture memory _f
  ) private pure returns (Program memory) {
    return Program({
      iv: _f.iv,
      logBytecode: _f.logBytecode,
      root: _f.root,
      logInvRate: _f.programRate
    });
  }

  /**
    A root of the proof tree from `TREE_DIR`: a program known by its commitment,
    with its claim.

    @param _name The fixture's name.

    @return _ The fixture, its JSON, and the proof.
  */
  function loadSettle (
    string memory _name
  ) private view returns (Fixture memory, string memory, bytes memory) {
    Fixture memory _fOutput;
    string memory _jsonOutput;
    bytes memory _proofOutput;
    _jsonOutput = vm.readFile(string.concat(TREE_DIR, _name, ".json"));
    _fOutput.iv = vm.parseJsonBytes32(_jsonOutput, ".iv");
    _fOutput.publicInput = vm.parseJsonBytes32(_jsonOutput, ".public_input");
    _fOutput.wrongPublicInput = vm.parseJsonBytes32(
      _jsonOutput, ".wrong_public_input"
    );
    _fOutput.logBytecode = vm.parseJsonUint(_jsonOutput, ".log_bytecode");
    _fOutput.lanes = vm.parseJsonBytes32Array(_jsonOutput, ".perm_lanes");
    _fOutput.stage = vm.parseJsonStringArray(_jsonOutput, ".perm_stage");
    _fOutput.root = vm.parseJsonBytes32(_jsonOutput, ".root");
    _fOutput.programRate = vm.parseJsonUint(
      _jsonOutput, ".program_log_inv_rate"
    );
    _fOutput.claim = vm.parseJsonUintArray(_jsonOutput, ".claim");
    _proofOutput = vm.readFileBinary(string.concat(TREE_DIR, _name, ".proof"));
    return (_fOutput, _jsonOutput, _proofOutput);
  }

  /**
    A root with its program opening, a unit at a time, the sponge held to the
    Rust verifier's (`verify_execution_committed`) after every unit, the
    opening's included.

    @param _name The fixture's name in `TREE_DIR`.
  */
  function traceSettle (
    string memory _name
  ) private view {
    (Fixture memory f, , bytes memory _proof) = loadSettle(_name);
    console.log(
      "%s, proof %d bytes, program 2^%d", _name, _proof.length, f.logBytecode
    );
    (Step[] memory _steps, uint256 _units, uint256 _gasUsed, uint256 _largest)
     = this.drive(_proof, "", f, f.publicInput, true);
    console.log(
      "  %d units, %d gas, largest unit %d", _units, _gasUsed, _largest
    );
    console.log(
      "  %d transactions planned, %d permutations", _steps.length,
      f.lanes.length
    );

    // What the opening costs: the same proof's units up to it.
    (, uint256 _before, uint256 _gasBefore, ) = this.driveUntil(
      _proof, "", f, f.publicInput, false, Ph.PROGRAM
    );
    console.log(
      "  the program opening: %d units, %d gas", _units - _before,
      _gasUsed - _gasBefore
    );
  }

  /// The join root's trace, its program opening included.
  function test_trace_settle_join () public view {
    traceSettle("stubsettle");
  }

  /// The leaf root's trace, its program opening included.
  function test_trace_settle_leaf () public view {
    traceSettle("stubleaf");
  }

  /**
    Every mutation of the join root is rejected for the Rust verifier's reason.
  */
  function test_mutations_settle_join () public view {
    (Fixture memory f, string memory _json, bytes memory _proof) = loadSettle(
      "stubsettle"
    );
    mutationsOf(f, _json, _proof, "");
  }

  /**
    Every mutation of the leaf root is rejected for the Rust verifier's reason.
  */
  function test_mutations_settle_leaf () public view {
    (Fixture memory f, string memory _json, bytes memory _proof) = loadSettle(
      "stubleaf"
    );
    mutationsOf(f, _json, _proof, "");
  }

  /**
    The whole root through the coordinator, cut under the cap: verified at the
    last transaction, for this program, this public input and this claim, and
    for no other.
  */
  function test_session_settle_join () public {
    (Fixture memory f, , bytes memory _proof) = loadSettle("stubsettle");
    (Step[] memory _steps, , , ) = this.drive(
      _proof, "", f, f.publicInput, false
    );
    bytes32[] memory _link = this.links(_proof, _steps);
    Program memory p = program(f);
    bytes32 _id = verifier.openCommitted(p, f.publicInput, f.claim, _link[0]);
    stateOf[_id] = verifier.initialStateCommitted(p, f.publicInput, f.claim);
    bytes32 _pid = verifier.programId(p);
    bytes32 _cid = verifier.claimId(f.claim);
    console.log("%d transactions", _steps.length);
    this.send(_proof, "", _id, _steps, _link, _steps.length - 1);
    assertFalse(
      verifier.verifiedCommitted(_pid, f.publicInput, _cid, _link[0]),
      "verified before the last transaction"
    );
    this.sendLast(_proof, "", _id, _steps, _link);
    assertTrue(
      verifier.verifiedCommitted(_pid, f.publicInput, _cid, _link[0]),
      "not verified after the last"
    );

    // Verified names the program, the public input and the claim.
    assertFalse(
      verifier.verifiedCommitted(_pid, f.wrongPublicInput, _cid, _link[0])
    );
    p.root = bytes32(uint256(p.root) ^ 1);
    assertFalse(
      verifier.verifiedCommitted(
        verifier.programId(p), f.publicInput, _cid, _link[0]
      )
    );
    f.claim[0] ^= 1;
    assertFalse(
      verifier.verifiedCommitted(
        _pid, f.publicInput, verifier.claimId(f.claim), _link[0]
      )
    );

    // And not the session of a program known by its bytecode.
    assertFalse(verifier.verified(f.iv, f.publicInput, _link[0]));
  }

  /**
    What a session of a committed program refuses to open, and the lies about
    the program that the opening refuses: another commitment, the commitment
    read at another rate, another claim.
  */
  function test_settle_refuses_another_program_or_claim () public {
    (Fixture memory f, , bytes memory _proof) = loadSettle("stubsettle");
    Program memory p = program(f);
    bytes32 _link = bytes32(uint256(1));

    /*
      A claim that is not a point of the stacked bytecode and a value, or not of
      the field.
    */
    uint256[] memory _short = new uint256[](f.claim.length - 1);
    vm.expectRevert(ProgramClaim.selector);
    verifier.openCommitted(p, f.publicInput, _short, _link);
    uint256[] memory _wide = new uint256[](f.claim.length);
    _wide[3] = 1 << 128;
    vm.expectRevert(ProgramClaim.selector);
    verifier.openCommitted(p, f.publicInput, _wide, _link);
    Program memory _none = program(f);
    _none.root = 0;
    vm.expectRevert(ProgramRoot.selector);
    verifier.openCommitted(_none, f.publicInput, f.claim, _link);

    /*
      The honest fixture verifies; each lie about what the opening is against
      does not.
    */
    this.drive(_proof, "", f, f.publicInput, false);
    bytes32 _root = f.root;
    f.root = bytes32(uint256(_root) ^ (1 << 200));
    assertEq(
      rejected(_proof, "", f, f.publicInput), ProgramRoot.selector,
      "another commitment"
    );
    f.root = _root;
    f.programRate = 3;
    assertTrue(
      rejected(_proof, "", f, f.publicInput) != bytes4(0),
      "the commitment read at another rate"
    );
    f.programRate = 4;
    uint256 _last = f.claim.length - 1;

    /*
      The claim a verification is opened for is the one the proof carries, or
      the opening stops there.
    */
    f.claim[_last] ^= 1;
    assertEq(
      rejected(_proof, "", f, f.publicInput), ProgramClaim.selector,
      "another claimed value"
    );
    f.claim[_last] ^= 1;
    f.claim[5] ^= 1 << 77;
    assertEq(
      rejected(_proof, "", f, f.publicInput), ProgramClaim.selector,
      "another claimed point"
    );
    f.claim[5] ^= 1 << 77;
    this.drive(_proof, "", f, f.publicInput, false);
  }

  /**
    The program opening is what ties the program that ran to the committed one:
    it opens the commitment at the claim the proof's own bus leaves. No mutated
    proof reaches that claim, so the state the opening reads is changed instead:
    the bus's value, a coordinate of each part of its point, the commitment, and
    the caller's claim. A stage is a pure function, so this is the check itself
    failing, with no session to protect it.
  */
  function test_the_program_opening_holds_the_bus_claim () public view {
    (Fixture memory f, , bytes memory _proof) = loadSettle("stubsettle");
    (bytes memory _raw, uint256 _front, uint256 _back) = this.seek(
      _proof, "", f, Ph.PROGRAM, 0
    );
    State memory s = abi.decode(_raw, (State));
    assertEq(
      s.zeta.length >= f.logBytecode ? s.bslot.length : 0, 4,
      "the bus's point is in the state"
    );
    this.finish(_proof, "", abi.encode(s), _front, _back);
    s.head[Hd.BYTECODE_VALUE] ^= 1;
    expectFrom(_proof, "", abi.encode(s), _front, _back, WhirTerminal.selector);
    s.head[Hd.BYTECODE_VALUE] ^= 1;
    s.zeta[0] ^= 1;
    expectFrom(_proof, "", abi.encode(s), _front, _back, WhirTerminal.selector);
    s.zeta[0] ^= 1;
    s.zeta[f.logBytecode - 1] ^= 1 << 100;
    expectFrom(_proof, "", abi.encode(s), _front, _back, WhirTerminal.selector);
    s.zeta[f.logBytecode - 1] ^= 1 << 100;
    s.bslot[0] ^= 1;
    expectFrom(_proof, "", abi.encode(s), _front, _back, WhirTerminal.selector);
    s.bslot[0] ^= 1;
    s.bslot[3] ^= 1 << 64;
    expectFrom(_proof, "", abi.encode(s), _front, _back, WhirTerminal.selector);
    s.bslot[3] ^= 1 << 64;
    s.head[Hd.PROGRAM_ROOT] ^= 1;
    expectFrom(_proof, "", abi.encode(s), _front, _back, ProgramRoot.selector);
    s.head[Hd.PROGRAM_ROOT] ^= 1;
    s.defer[0] ^= 1;
    expectFrom(_proof, "", abi.encode(s), _front, _back, ProgramClaim.selector);
    s.defer[0] ^= 1;
    s.defer[s.defer.length - 1] ^= 1;
    expectFrom(_proof, "", abi.encode(s), _front, _back, ProgramClaim.selector);
    s.defer[s.defer.length - 1] ^= 1;

    // The commitment read at another rate is another opening.
    s.head[Hd.PROGRAM_RATE] = 3;
    try this.finish(_proof, "", abi.encode(s), _front, _back) {
      revert("the commitment opened at another rate");
    } catch {}
    s.head[Hd.PROGRAM_RATE] = 4;
    this.finish(_proof, "", abi.encode(s), _front, _back);
  }

  /**
    The selector of the error the Rust verifier names: `GkrLayer` takes
    arguments, every other error none.

    @param _name The error's name.

    @return _ The selector.
  */
  function selectorOf (
    string memory _name
  ) private pure returns (bytes4) {
    if (keccak256(bytes(_name)) == keccak256("GkrLayer")) {
      return GkrLayer.selector;
    }
    return bytes4(keccak256(bytes(string.concat(_name, "()"))));
  }

  /**
    The selector a proof is rejected with. Reverts if it is accepted.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, or empty.
    @param _f The fixture.
    @param _publicInput The public input to verify against.

    @return _ The first four bytes of the revert data.
  */
  function rejected (
    bytes memory _proof,
    bytes memory _bytecode,
    Fixture memory _f,
    bytes32 _publicInput
  ) private view returns (bytes4) {
    bytes4 _selectorOutput;
    try this.drive(_proof, _bytecode, _f, _publicInput, false) {
      revert("a mutated proof was accepted");
    } catch (bytes memory _reason) {
      _selectorOutput = bytes4(_reason);
    }
    return _selectorOutput;
  }

  /**
    Every mutated proof is rejected, and for the reason the Rust verifier gives.

    @param _name The fixture's name.
  */
  function mutations (
    string memory _name
  ) private view {
    (Fixture memory f, string memory _json, bytes memory _proof,
    bytes memory _bytecode) = load(_name);
    mutationsOf(f, _json, _proof, _bytecode);
  }

  /**
    Each of the fixture's mutations, then the proof cut short by a byte,
    lengthened by a byte, and against the wrong public input: each must be
    rejected with the error the Rust verifier reports for it.

    @param _f The fixture.
    @param _json The fixture's JSON, which lists the mutations and the errors.
    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, or empty.
  */
  function mutationsOf (
    Fixture memory _f,
    string memory _json,
    bytes memory _proof,
    bytes memory _bytecode
  ) private view {
    uint256[] memory _offsets =
      vm.parseJsonUintArray(_json, ".mutation_offset");
    uint256[] memory _masks = vm.parseJsonUintArray(_json, ".mutation_mask");
    string[] memory _errors =
      vm.parseJsonStringArray(_json, ".mutation_error");
    uint256 _differing;
    for (uint256 k = 0; k < _offsets.length; ++k) {
      _proof[_offsets[k]] ^= bytes1(uint8(_masks[k]));
      bytes4 _selector = rejected(_proof, _bytecode, _f, _f.publicInput);
      _proof[_offsets[k]] ^= bytes1(uint8(_masks[k]));
      if (_selector != selectorOf(_errors[k])) {
        ++_differing;
        console.log(
          "offset %d, mask %d: Rust reports %s, the contract", _offsets[k],
          _masks[k], _errors[k]
        );
        console.logBytes4(_selector);
      }
    }
    {
      bytes memory _short = new bytes(_proof.length - 1);
      bytes memory _long = new bytes(_proof.length + 1);
      for (uint256 k = 0; k < _proof.length; ++k) {
        if (k + 1 < _proof.length) {
          _short[k] = _proof[k];
        }
        _long[k] = _proof[k];
      }
      if (
        rejected(_short, _bytecode, _f, _f.publicInput) !=
        selectorOf(vm.parseJsonString(_json, ".truncated_error"))
      ) {
        ++_differing;
        console.log(
          "a truncated proof is rejected for another reason than Rust's"
        );
      }
      if (
        rejected(_long, _bytecode, _f, _f.publicInput) !=
        selectorOf(vm.parseJsonString(_json, ".extended_error"))
      ) {
        ++_differing;
        console.log(
          "an extended proof is rejected for another reason than Rust's"
        );
      }
    }
    if (
      rejected(_proof, _bytecode, _f, _f.wrongPublicInput) !=
      selectorOf(vm.parseJsonString(_json, ".wrong_public_input_error"))
    ) {
      ++_differing;
      console.log(
        "a wrong public input is rejected for another reason than Rust's"
      );
    }
    console.log(
      "%d mutations, %d rejected for another reason than Rust's",
      _offsets.length + 3, _differing
    );
    assertEq(_differing, 0);
  }

  /**
    Every mutation of `preimage` at inverse rate 2^4 is rejected for the Rust
    verifier's reason.
  */
  function test_mutations_preimage_rate4 () public view {
    mutations("preimage.rate4");
  }

  /**
    Every mutation of `preimage` at inverse rate 2^1 is rejected for the Rust
    verifier's reason.
  */
  function test_mutations_preimage_rate1 () public view {
    mutations("preimage.rate1");
  }

  /**
    Every mutation of `hashchain4096` at inverse rate 2^4 is rejected for the
    Rust verifier's reason.
  */
  function test_mutations_hashchain_rate4 () public view {
    mutations("hashchain4096.rate4");
  }

  /**
    The plan's chunks, and each one's link: `link_k =
    keccak256(keccak256(front_k), keccak256(back_k), units_k, link_(k+1))`, zero
    after the last.

    @param _proof The proof's bytes.
    @param _steps The plan's transactions.

    @return _ The links, `link_0` first and a zero after the last.
  */
  function links (
    bytes calldata _proof,
    Step[] memory _steps
  ) external pure returns (bytes32[] memory) {
    bytes32[] memory _out = new bytes32[](_steps.length + 1);
    uint256 _front;
    uint256 _back = _proof.length;
    uint256[] memory _fronts = new uint256[](_steps.length);
    uint256[] memory _backs = new uint256[](_steps.length);
    for (uint256 k = 0; k < _steps.length; ++k) {
      (_fronts[k], _backs[k]) = (_front, _back);
      _front += _steps[k].front;
      _back -= _steps[k].back;
    }
    for (uint256 k = _steps.length; k > 0; --k) {
      uint256 _f0 = _fronts[k - 1];
      uint256 _b1 = _backs[k - 1];
      _out[k - 1] = keccak256(
        abi.encode(
          keccak256(_proof[_f0:_f0 + _steps[k - 1].front]),
          keccak256(_proof[_b1 - _steps[k - 1].back:_b1]), _steps[k - 1].units,
          _out[k]
        )
      );
    }
    return _out;
  }

  /**
    Send the plan's transactions through the coordinator, up to `limit` of them.
    Returns the state the next one starts from, and where the cursors stand.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, sent with the last transaction.
    @param _id The session's id.
    @param _steps The plan's transactions.
    @param _link The plan's links.
    @param _limit How many transactions to send.

    @return _ The state the next transaction starts from, the front cursor, and
      the back cursor.
  */
  function send (
    bytes calldata _proof,
    bytes calldata _bytecode,
    bytes32 _id,
    Step[] memory _steps,
    bytes32[] memory _link,
    uint256 _limit
  ) external returns (bytes memory, uint256, uint256) {
    bytes memory _stateOutput;
    uint256 _frontOutput;
    uint256 _backOutput;
    _stateOutput = stateOf[_id];
    _backOutput = _proof.length;
    uint256 _largest;
    uint256 _widest;
    uint256 _total;
    for (uint256 k = 0; k < _steps.length && k < _limit; ++k) {
      bytes calldata _frontSlice =
        _proof[_frontOutput:_frontOutput + _steps[k].front];
      bytes calldata _backSlice =
        _proof[_backOutput - _steps[k].back:_backOutput];
      bool _last = k + 1 == _steps.length;
      IStage _stage = verifier.stageOf(word(_stateOutput, 0));
      bytes memory _next =
        _stage.run(
          _stateOutput, _frontSlice, _backSlice, _last ? _bytecode : bytes(""),
          _steps[k].units
        );
      {

        /*
          The call's calldata: the selector, seven words of head, four byte
          strings each with its length.
        */
        uint256 _size =
          4 + 32 * 11 + ((_stateOutput.length + 31) & ~uint256(31)) + (
            (_frontSlice.length + 31) & ~uint256(31)
          ) + ((_backSlice.length + 31) & ~uint256(31)) + (
            _last ? (_bytecode.length + 31) & ~uint256(31) : 0
          );
        if (_size > _widest) {
          _widest = _size;
        }
        _total += _size;
      }
      uint256 _before = gasleft();
      verifier.advance(
        _id, _stateOutput, _frontSlice, _backSlice,
        _last ? _bytecode : bytes(""), _steps[k].units, _link[k + 1]
      );
      uint256 _spent = _before - gasleft();
      if (_spent > _largest) {
        _largest = _spent;
      }
      _stateOutput = _next;
      _frontOutput += _steps[k].front;
      _backOutput -= _steps[k].back;
    }
    console.log("largest transaction: %d gas of execution", _largest);
    console.log(
      "calldata: largest transaction %d bytes, %d bytes in all", _widest, _total
    );
    require(
      _largest < TX_GAS_CAP - 2_000_000, "a transaction is too close to the cap"
    );

    /*
      A node's transaction pool takes no transaction over 131,072 bytes; a
      signed one adds little to its calldata.
    */
    require(
      _widest < POOL_TX_BYTES - 1024, "a transaction is too large for the pool"
    );
    return (_stateOutput, _frontOutput, _backOutput);
  }

  /**
    Load a fixture, register its bytecode, plan its transactions, and open a
    session for them.

    @param _name The fixture's name.

    @return _ The fixture, the proof, the bytecode, the plan, its links, and the
      session's id.
  */
  function openSession (
    string memory _name
  ) private returns (
    Fixture memory, bytes memory, bytes memory, Step[] memory, bytes32[] memory
    , bytes32
  ) {
    Fixture memory _fOutput;
    bytes memory _proofOutput;
    bytes memory _bytecodeOutput;
    Step[] memory _stepsOutput;
    bytes32[] memory _linkOutput;
    bytes32 _idOutput;
    (_fOutput, , _proofOutput, _bytecodeOutput) = load(_name);
    assertEq(
      verifier.register(_bytecodeOutput), _fOutput.iv,
      "the registered IV is the Rust one"
    );
    (_stepsOutput, , , ) = this.drive(
      _proofOutput, _bytecodeOutput, _fOutput, _fOutput.publicInput, false
    );
    _linkOutput = this.links(_proofOutput, _stepsOutput);
    _idOutput = verifier.open(
      _fOutput.iv, _fOutput.publicInput, _linkOutput[0]
    );
    stateOf[_idOutput] = verifier.initialState(
      _fOutput.iv, _fOutput.publicInput
    );
    return (_fOutput, _proofOutput, _bytecodeOutput, _stepsOutput, _linkOutput,
    _idOutput);
  }

  /**
    The whole proof through the coordinator, cut under the cap: verified at the
    last transaction and not before.
  */
  function test_session_preimage_rate4 () public {
    (Fixture memory f, bytes memory _proof, bytes memory _bytecode,
    Step[] memory _steps, bytes32[] memory _link, bytes32 _id) = openSession(
      "preimage.rate4"
    );
    console.log("%d transactions", _steps.length);
    this.send(_proof, _bytecode, _id, _steps, _link, _steps.length - 1);
    assertFalse(
      verifier.verified(f.iv, f.publicInput, _link[0]),
      "verified before the last transaction"
    );
    this.sendLast(_proof, _bytecode, _id, _steps, _link);
    assertTrue(
      verifier.verified(f.iv, f.publicInput, _link[0]),
      "not verified after the last transaction"
    );
  }

  /**
    The last transaction of a plan, from the state the others left.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode.
    @param _id The session's id.
    @param _steps The plan's transactions.
    @param _link The plan's links.
  */
  function sendLast (
    bytes calldata _proof,
    bytes calldata _bytecode,
    bytes32 _id,
    Step[] memory _steps,
    bytes32[] memory _link
  ) external {
    (bytes memory _state, uint256 _front, uint256 _back) = this.replay(
      _proof, _id, _steps, _steps.length - 1
    );
    uint256 k = _steps.length - 1;
    verifier.advance(
      _id, _state, _proof[_front:_front + _steps[k].front],
      _proof[_back - _steps[k].back:_back], _bytecode, _steps[k].units,
      _link[k + 1]
    );
  }

  /**
    The state after the plan's first `count` transactions, computed off the
    coordinator.

    @param _proof The proof's bytes.
    @param _id The session's id.
    @param _steps The plan's transactions.
    @param _count How many transactions to run.

    @return _ The state the next transaction starts from, the front cursor, and
      the back cursor.
  */
  function replay (
    bytes calldata _proof,
    bytes32 _id,
    Step[] memory _steps,
    uint256 _count
  ) external view returns (bytes memory, uint256, uint256) {
    bytes memory _stateOutput;
    uint256 _frontOutput;
    uint256 _backOutput;
    _stateOutput = stateOf[_id];
    _backOutput = _proof.length;
    for (uint256 k = 0; k < _count; ++k) {
      _stateOutput = verifier.stageOf(word(_stateOutput, 0)).run(
        _stateOutput, _proof[_frontOutput:_frontOutput + _steps[k].front],
        _proof[_backOutput - _steps[k].back:_backOutput], "", _steps[k].units
      );
      _frontOutput += _steps[k].front;
      _backOutput -= _steps[k].back;
    }
    return (_stateOutput, _frontOutput, _backOutput);
  }

  /**
    One transaction of the plan, with whatever the caller changed.

    @param _id The session's id.
    @param _state The state the transaction starts from.
    @param _front The front slice.
    @param _back The back slice.
    @param _aux The data a unit checks by itself: the bytecode, on the last
      transaction.
    @param _units How many units the transaction runs.
    @param _nextLink The link of the chunk after this one.
  */
  function attempt (
    bytes32 _id,
    bytes memory _state,
    bytes memory _front,
    bytes memory _back,
    bytes memory _aux,
    uint256 _units,
    bytes32 _nextLink
  ) external {
    verifier.advance(_id, _state, _front, _back, _aux, _units, _nextLink);
  }

  /**
    Bytes `from` to `to` of `data`, copied to memory.

    @param _data The bytes.
    @param _from The first byte's offset.
    @param _to The offset past the last byte.

    @return _ The slice.
  */
  function slice (
    bytes calldata _data,
    uint256 _from,
    uint256 _to
  ) external pure returns (bytes memory) {
    return _data[_from:_to];
  }

  /// What a session refuses.
  function test_session_attacks () public {
    (Fixture memory f, bytes memory _proof, bytes memory _bytecode,
    Step[] memory _steps, bytes32[] memory _link, bytes32 _id) = openSession(
      "preimage.rate4"
    );
    bytes memory _state = stateOf[_id];
    bytes memory _front = this.slice(_proof, 0, _steps[0].front);
    bytes memory _back =
      this.slice(_proof, _proof.length - _steps[0].back, _proof.length);

    // Opening it again, or opening for a program nobody registered.
    vm.expectRevert(SessionExists.selector);
    verifier.open(f.iv, f.publicInput, _link[0]);
    vm.expectRevert(UnknownProgram.selector);
    verifier.open(bytes32(uint256(f.iv) ^ 1), f.publicInput, _link[0]);

    // A state that is not the session's.
    _state[_state.length - 1] ^= 0x01;
    vm.expectRevert(WrongSession.selector);
    this.attempt(_id, _state, _front, _back, "", _steps[0].units, _link[1]);
    _state[_state.length - 1] ^= 0x01;

    // A chunk that is not the pinned one.
    _front[5] ^= 0x01;
    vm.expectRevert(WrongSession.selector);
    this.attempt(_id, _state, _front, _back, "", _steps[0].units, _link[1]);
    _front[5] ^= 0x01;

    // A link that is not the next chunk's.
    vm.expectRevert(WrongSession.selector);
    this.attempt(_id, _state, _front, _back, "", _steps[0].units, _link[2]);

    // Fewer units than the chunk was pinned with, or more.
    vm.expectRevert(WrongSession.selector);
    this.attempt(_id, _state, _front, _back, "", _steps[0].units - 1, _link[1]);
    vm.expectRevert(WrongSession.selector);
    this.attempt(_id, _state, _front, _back, "", _steps[0].units + 1, _link[1]);

    // The second transaction before the first.
    {
      (bytes memory _second, , ) = this.replay(_proof, _id, _steps, 1);
      bytes memory _front1 =
        this.slice(_proof, _steps[0].front, _steps[0].front + _steps[1].front);
      bytes memory _back1 =
        this.slice(
          _proof, _proof.length - _steps[0].back - _steps[1].back,
          _proof.length - _steps[0].back
        );
      vm.expectRevert(WrongSession.selector);
      this.attempt(
        _id, _second, _front1, _back1, "", _steps[1].units, _link[2]
      );
    }

    // The first transaction, then the same again.
    this.attempt(_id, _state, _front, _back, "", _steps[0].units, _link[1]);
    vm.expectRevert(WrongSession.selector);
    this.attempt(_id, _state, _front, _back, "", _steps[0].units, _link[1]);

    /*
      All but the last, then the last with another program's bytecode, then as
      it should be, then again.
    */
    this.sendRest(_proof, _id, _steps, _link);
    (bytes memory _lastState, uint256 _at_, uint256 _end) = this.replay(
      _proof, _id, _steps, _steps.length - 1
    );
    uint256 k = _steps.length - 1;
    bytes memory _lastFront = this.slice(_proof, _at_, _at_ + _steps[k].front);
    bytes memory _lastBack = this.slice(_proof, _end - _steps[k].back, _end);
    _bytecode[24] ^= 0x01;
    vm.expectRevert(WrongBytecode.selector);
    this.attempt(
      _id, _lastState, _lastFront, _lastBack, _bytecode, _steps[k].units, 0
    );
    _bytecode[24] ^= 0x01;
    assertFalse(verifier.verified(f.iv, f.publicInput, _link[0]));
    this.attempt(
      _id, _lastState, _lastFront, _lastBack, _bytecode, _steps[k].units, 0
    );
    assertTrue(verifier.verified(f.iv, f.publicInput, _link[0]));
    vm.expectRevert(WrongSession.selector);
    this.attempt(
      _id, _lastState, _lastFront, _lastBack, _bytecode, _steps[k].units, 0
    );
  }

  /**
    Units that read no bytes cannot be left off a chunk. The ring switch's chunk
    is read whole by its first unit; were the session to advance on that unit
    alone, the next chunk would fit no stage and the session would be stranded.
  */
  function test_session_units_are_pinned () public {
    (, bytes memory _proof, bytes memory _bytecode, Step[] memory _steps,
    bytes32[] memory _link, bytes32 _id) = openSession("preimage.rate4");
    _bytecode;
    uint256 _ring = type(uint256).max;
    bytes memory _state = stateOf[_id];
    (uint256 _front, uint256 _back) = (0, _proof.length);
    for (uint256 k = 0; k < _steps.length; ++k) {
      if (word(_state, 0) == Ph.RING_HEAD) {
        _ring = k;
        break;
      }
      bytes memory _frontSlice =
        this.slice(_proof, _front, _front + _steps[k].front);
      bytes memory _backSlice =
        this.slice(_proof, _back - _steps[k].back, _back);
      bytes memory _next =
        verifier.stageOf(word(_state, 0)).run(
          _state, _frontSlice, _backSlice, "", _steps[k].units
        );
      this.attempt(
        _id, _state, _frontSlice, _backSlice, "", _steps[k].units, _link[k + 1]
      );
      _state = _next;
      _front += _steps[k].front;
      _back -= _steps[k].back;
    }
    assertTrue(
      _ring != type(uint256).max,
      "the plan has a chunk that starts at the ring switch"
    );
    assertGt(
      _steps[_ring].units, 1,
      "the ring switch's chunk holds units that read nothing"
    );
    bytes memory _ringFront =
      this.slice(_proof, _front, _front + _steps[_ring].front);
    bytes memory _ringBack =
      this.slice(_proof, _back - _steps[_ring].back, _back);

    /*
      The stage itself would run the first unit alone on these slices, to their
      last byte.
    */
    verifier.stageOf(Ph.RING_HEAD).run(_state, _ringFront, _ringBack, "", 1);
    vm.expectRevert(WrongSession.selector);
    this.attempt(_id, _state, _ringFront, _ringBack, "", 1, _link[_ring + 1]);
    this.attempt(
      _id, _state, _ringFront, _ringBack, "", _steps[_ring].units,
      _link[_ring + 1]
    );
  }

  /**
    The state when the verifier first stands at `phase` with its counter at
    `counter`, and the cursors there.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, or empty.
    @param _f The fixture.
    @param _phase The phase to stop at.
    @param _counter The counter to stop at.

    @return _ The state there, the front cursor, and the back cursor.
  */
  function seek (
    bytes calldata _proof,
    bytes calldata _bytecode,
    Fixture memory _f,
    uint256 _phase,
    uint256 _counter
  ) external view returns (bytes memory, uint256, uint256) {
    bytes memory _stateOutput;
    uint256 _frontOutput;
    uint256 _backOutput;
    _stateOutput = new bytes(STATE_CAPACITY);
    {
      bytes memory _initial =
        _f.root == 0 ? Init.state(_f.iv, _f.logBytecode, _f.publicInput) :
        Init.committed(
          _f.iv, _f.logBytecode, _f.root, _f.programRate, _f.publicInput,
          _f.claim
        );
      assembly ("memory-safe") {
        mcopy(_stateOutput, _initial, add(mload(_initial), 32))
      }
    }
    _backOutput = _proof.length;
    uint256 _mark;
    assembly ("memory-safe") {
      _mark := mload(0x40)
    }
    while (!(
      word(_stateOutput, 0) == _phase && word(_stateOutput, 1) == _counter
    )) {
      require(
        word(_stateOutput, 0) != Ph.DONE, "the verifier never stood there"
      );
      (bytes memory _next, uint256 _frontRead, uint256 _backRead) =
      verifier.stageOf(
        word(_stateOutput, 0)
      ).trial(
        _stateOutput, _proof[_frontOutput:_backOutput],
        _proof[_frontOutput:_backOutput], _bytecode, 1
      );
      _frontOutput += _frontRead;
      _backOutput -= _backRead;
      assembly ("memory-safe") {
        mcopy(_stateOutput, _next, add(mload(_next), 32))
        mstore(0x40, _mark)
      }
    }
    return (_stateOutput, _frontOutput, _backOutput);
  }

  /**
    From `from` to the last unit, a unit at a time.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, or empty.
    @param _from The state to start from.
    @param _front The front cursor.
    @param _back The back cursor.
  */
  function finish (
    bytes calldata _proof,
    bytes calldata _bytecode,
    bytes memory _from,
    uint256 _front,
    uint256 _back
  ) external view {
    bytes memory _state = new bytes(STATE_CAPACITY);
    assembly ("memory-safe") {
      mcopy(_state, _from, add(mload(_from), 32))
    }
    uint256 _mark;
    assembly ("memory-safe") {
      _mark := mload(0x40)
    }
    while (word(_state, 0) != Ph.DONE) {
      (bytes memory _next, uint256 _frontRead, uint256 _backRead) =
      verifier.stageOf(
        word(_state, 0)
      ).trial(
        _state, _proof[_front:_back], _proof[_front:_back], _bytecode, 1
      );
      _front += _frontRead;
      _back -= _backRead;
      assembly ("memory-safe") {
        mcopy(_state, _next, add(mload(_next), 32))
        mstore(0x40, _mark)
      }
    }
  }

  /**
    Run `finish` from a tampered state and require it to revert with `selector`.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode, or empty.
    @param _state The tampered state.
    @param _front The front cursor.
    @param _back The back cursor.
    @param _selector The error the state must be refused with.
  */
  function expectFrom (
    bytes memory _proof,
    bytes memory _bytecode,
    bytes memory _state,
    uint256 _front,
    uint256 _back,
    bytes4 _selector
  ) private view {
    try this.finish(_proof, _bytecode, _state, _front, _back) {
      revert("a tampered state was accepted");
    } catch (bytes memory _reason) {
      assertEq(bytes4(_reason), _selector);
    }
  }

  /**
    Three checks no mutated proof reaches, each made to fail by changing the
    state it reads. A stage is a pure function, so this is the check itself
    failing, with no session to protect it.
  */
  function test_checks_the_mutations_do_not_reach () public view {
    (Fixture memory f, , bytes memory _proof, bytes memory _bytecode) = load(
      "preimage.rate4"
    );
    {

      // A count tree whose root is zero.
      (bytes memory _raw, uint256 _front, uint256 _back) = this.seek(
        _proof, _bytecode, f, Ph.BUS_TAIL, 0
      );
      State memory s = abi.decode(_raw, (State));
      this.finish(_proof, _bytecode, abi.encode(s), _front, _back);
      s.head[Hd.COUNT_ROOT] = 0;
      expectFrom(
        _proof, _bytecode, abi.encode(s), _front, _back, BusCountZero.selector
      );
    }
    {

      /*
        A final level whose folded lane is not the one its rows fold to: the
        rows still open to the root, and the check Rust makes per query, held
        back here until the root is checked, then fails.
      */
      uint256 _last = 0;
      (bytes memory _raw, uint256 _front, uint256 _back) = (new bytes(0), 0, 0);
      for (uint256 _level = 1; _level < 6; ++_level) {
        try this.seek(
          _proof, _bytecode, f, Ph.W_ROW, _level
        ) returns (bytes memory _r, uint256 _a, uint256 _b) {
          (_raw, _front, _back, _last) = (_r, _a, _b, _level);
        } catch {
          break;
        }
      }
      assertGt(_last, 0, "the proof has a final level");
      State memory s = abi.decode(_raw, (State));
      s.x[0] ^= 1;
      expectFrom(
        _proof, _bytecode, abi.encode(s), _front, _back, WhirFinalQuery.selector
      );
      s.x[0] ^= 1;
      s.x[s.x.length - 1] ^= 1 << 127;
      expectFrom(
        _proof, _bytecode, abi.encode(s), _front, _back, WhirFinalQuery.selector
      );
    }
    {

      // A bytecode claim the program's bytecode does not meet.
      (bytes memory _raw, uint256 _front, uint256 _back) = this.seek(
        _proof, _bytecode, f, Ph.BYTECODE, 0
      );
      State memory s = abi.decode(_raw, (State));
      s.head[Hd.BYTECODE_VALUE] ^= 1;
      expectFrom(
        _proof, _bytecode, abi.encode(s), _front, _back, BytecodeValue.selector
      );
    }
  }

  /**
    The Keccak stage never holds a claim's 1600 position weights. The first
    claim's are its output word weights in `State.x`, beside the input words';
    a later claim's are 25 lane weights in `State.y` with the point of `z` and
    that point's kernel. At every layer, and at the opening, each check that
    reads them fails when one of them changes.
  */
  function test_keccak_held_weights_are_checked_at_every_layer () public view {
    (Fixture memory f, , bytes memory _proof, bytes memory _bytecode) = load(
      "hashchain4096.rate4"
    );
    uint256 _tampered;
    for (uint256 _layer = 0; _layer < Tables.KECCAK_DEPTH; ++_layer) {
      {

        /*
          The product check weighs iota's flips of a round constant by lane 0's
          weights.
        */
        (bytes memory _raw, uint256 _front, uint256 _back) = this.seek(
          _proof, _bytecode, f, Ph.K_PRODUCT, _layer
        );
        State memory s = abi.decode(_raw, (State));
        if (_layer == 0) {
          assertEq(
            s.y.length, 0, "the first claim holds no weights of its own"
          );
          s.x[s.x.length - WEIGHTS] ^= 1;
          expectFrom(
            _proof, _bytecode, abi.encode(s), _front, _back,
            KeccakProduct.selector
          );
          ++_tampered;
        } else {
          assertEq(
            s.y.length, 95, "25 lane weights, a point of 6, its kernel of 64"
          );

          /*
            Lane 0 of the transpose reads its own rotation, which is none,
            scaled by lane weight 0.
          */
          s.y[0] ^= 1;
          expectFrom(
            _proof, _bytecode, abi.encode(s), _front, _back,
            KeccakProduct.selector
          );
          s.y[0] ^= 1;

          /*
            The kernel's entry under the lowest bit of the first segment's
            constant.
          */
          uint256 _constant_ =
            F.item(Tables.KECCAK_RC, Tables.KECCAK_DEPTH - _layer - 1, 8);
          uint256 z;
          while ((_constant_ >> z) & 1 == 0) ++z;
          s.y[31 + z] ^= 1;
          expectFrom(
            _proof, _bytecode, abi.encode(s), _front, _back,
            KeccakProduct.selector
          );
          _tampered += 2;
        }
      }
      {

        /*
          The layer check evaluates all of the claim's weights at the local
          point.
        */
        (bytes memory _raw, uint256 _front, uint256 _back) = this.seek(
          _proof, _bytecode, f, Ph.K_WEIGHTS, _layer
        );
        State memory s = abi.decode(_raw, (State));
        uint256[] memory _held = _layer == 0 ? s.x : s.y;
        uint256 _from = _layer == 0 ? s.x.length - WEIGHTS : 0;

        /*
          The first claim's output word weights, or a later claim's 25 lane
          weights and the six coordinates of its point.
        */
        for (
          uint256 k = 0; k < (_layer == 0 ? Tables.OUTPUT_WORDS : 31); ++k
        ) {
          _held[_from + k] ^= 1 << (k % 128);
          expectFrom(
            _proof, _bytecode, abi.encode(s), _front, _back,
            KeccakLayer.selector
          );
          _held[_from + k] ^= 1 << (k % 128);
          ++_tampered;
        }
      }
    }
    {

      /*
        The opening reads the first claim's output word weights, through the
        committed outputs' row, and the input words' weights.
      */
      (bytes memory _raw, uint256 _front, uint256 _back) = this.seek(
        _proof, _bytecode, f, Ph.K_SLICES, Tables.KECCAK_DEPTH
      );
      State memory s = abi.decode(_raw, (State));
      for (uint256 k = 0; k < WEIGHTS; ++k) {
        s.x[s.x.length - WEIGHTS + k] ^= 1;
        expectFrom(
          _proof, _bytecode, abi.encode(s), _front, _back,
          KeccakOpening.selector
        );
        s.x[s.x.length - WEIGHTS + k] ^= 1;
        ++_tampered;
      }
    }
    {

      /*
        The opening reads the last claim's row: every lane weight and every
        kernel entry.
      */
      (bytes memory _raw, uint256 _front, uint256 _back) = this.seek(
        _proof, _bytecode, f, Ph.K_ROW, Tables.KECCAK_DEPTH
      );
      State memory s = abi.decode(_raw, (State));
      assertEq(s.y.length, 95);
      for (uint256 k = 0; k < 95; ++k) {

        // the point, which the row reads through its kernel
        if (k >= 25 && k < 31) {
          continue;
        }
        s.y[k] ^= 1;
        expectFrom(
          _proof, _bytecode, abi.encode(s), _front, _back,
          KeccakOpening.selector
        );
        s.y[k] ^= 1;
        ++_tampered;
      }
    }
    console.log(
      "%d held weights changed, each refused by the check that reads it",
      _tampered
    );
  }

  /**
    What the last unit costs, which evaluates the program's bytecode: its slope
    in the program's length is what a larger guest pays on every proof.
  */
  function test_gas_of_the_bytecode_unit () public view {
    string[2] memory _names = ["preimage.rate4", "hashchain4096.rate4"];
    for (uint256 k = 0; k < _names.length; ++k) {
      (Fixture memory f, , bytes memory _proof, bytes memory _bytecode) = load(
        _names[k]
      );
      (bytes memory _state, uint256 _front, uint256 _back) = this.seek(
        _proof, _bytecode, f, Ph.BYTECODE, 0
      );
      uint256 _spent = this.lastUnit(_proof, _bytecode, _state, _front, _back);
      console.log(
        "%s: %d instructions, last unit %d gas", _names[k],
        _bytecode.length / 128, _spent
      );
    }
  }

  /**
    The gas of the bytecode unit from `state`.

    @param _proof The proof's bytes.
    @param _bytecode The program's bytecode.
    @param _state The state at `Ph.BYTECODE`.
    @param _front The front cursor.
    @param _back The back cursor.

    @return _ The unit's gas.
  */
  function lastUnit (
    bytes calldata _proof,
    bytes calldata _bytecode,
    bytes memory _state,
    uint256 _front,
    uint256 _back
  ) external view returns (uint256) {
    IStage _stage = verifier.stageOf(Ph.BYTECODE);
    uint256 _spent = gasleft();
    _stage.trial(
      _state, _proof[_front:_back], _proof[_front:_back], _bytecode, 1
    );
    _spent -= gasleft();
    return _spent;
  }

  /**
    Writes slot `slot` of instruction `pc` of a stacked bytecode, a word
    little-endian.

    @param _bytecode The stacked bytecode, written in place.
    @param _pc The instruction.
    @param _slot The slot.
    @param _word The word.
  */
  function setSlot (
    bytes memory _bytecode,
    uint256 _pc,
    uint256 _slot,
    uint256 _word
  ) private pure {
    uint256 n = _bytecode.length / 128;
    uint256 _at = 8 * (_slot * n + _pc);
    for (uint256 k = 0; k < 8; ++k) {
      _bytecode[_at + k] = bytes1(uint8(_word >> (8 * k)));
    }
  }

  /**
    The first instruction whose opcode slot is `opcode`.

    @param _bytecode The stacked bytecode.
    @param _opcode The opcode word, one bit.

    @return _ Its index.
  */
  function findOpcode (
    bytes memory _bytecode,
    uint256 _opcode
  ) private pure returns (uint256) {
    uint256 n = _bytecode.length / 128;
    for (uint256 _pc = 0; _pc < n; ++_pc) {
      if (uint8(_bytecode[8 * (3 * n + _pc)]) == _opcode) {
        return _pc;
      }
    }
    revert("no such instruction");
  }

  /**
    `register` holds a `KECCAK`'s flag word and a `SET`'s operands to
    `bytecode.rs`: exactly one write mode (bit 3 the state, bit 4 two cells,
    bits 5 to 12 a placed write), the odd output layout (bit 1) only with the
    state, the value slots (bit 2) only in the even message layout (bit 0
    clear), nothing from bit 13; a `SET` has its offset and three limbs, slots
    4 to 7, and nothing from slot 8.
  */
  function test_register_holds_the_flag_word_and_set_to_bytecode_rs () public {
    (, , , bytes memory _bytecode) = load("preimage.rate4");
    uint256 _keccak = findOpcode(_bytecode, 1 << 5);
    uint256[2][13] memory _cases = [
      [uint256(1 << 3), 1],
      [uint256(1 << 4), 1],
      [uint256(1 << 5), 1],
      [uint256(1 << 12), 1],
      [uint256((1 << 1) | (1 << 3)), 1],
      [uint256((1 << 2) | (1 << 4)), 1],
      [uint256(1 | (1 << 3)), 1],
      [uint256(0), 0],
      [uint256((1 << 3) | (1 << 4)), 0],
      [uint256((1 << 5) | (1 << 6)), 0],
      [uint256((1 << 1) | (1 << 4)), 0],
      [uint256(1 | (1 << 2) | (1 << 3)), 0],
      [uint256((1 << 13) | (1 << 3)), 0]
    ];
    for (uint256 k = 0; k < _cases.length; ++k) {
      bytes memory _program = bytes.concat(_bytecode);
      setSlot(_program, _keccak, 14, _cases[k][0]);
      if (_cases[k][1] == 0) {
        vm.expectRevert(BytecodeShape.selector);
      }
      verifier.register(_program);
    }
    uint256 _set = findOpcode(_bytecode, 1 << 2);
    bytes memory _limb = bytes.concat(_bytecode);
    setSlot(_limb, _set, 7, 0x1234);
    verifier.register(_limb);
    bytes memory _past = bytes.concat(_bytecode);
    setSlot(_past, _set, 8, 1);
    vm.expectRevert(BytecodeShape.selector);
    verifier.register(_past);
  }

  /**
    Transactions 1 to the last but one of a plan whose first is already sent.

    @param _proof The proof's bytes.
    @param _id The session's id.
    @param _steps The plan's transactions.
    @param _link The plan's links.
  */
  function sendRest (
    bytes calldata _proof,
    bytes32 _id,
    Step[] memory _steps,
    bytes32[] memory _link
  ) external {
    (bytes memory _state, uint256 _front, uint256 _back) = this.replay(
      _proof, _id, _steps, 1
    );
    for (uint256 k = 1; k + 1 < _steps.length; ++k) {
      bytes calldata _frontSlice = _proof[_front:_front + _steps[k].front];
      bytes calldata _backSlice = _proof[_back - _steps[k].back:_back];
      bytes memory _next =
        verifier.stageOf(word(_state, 0)).run(
          _state, _frontSlice, _backSlice, "", _steps[k].units
        );
      verifier.advance(
        _id, _state, _frontSlice, _backSlice, "", _steps[k].units, _link[k + 1]
      );
      _state = _next;
      _front += _steps[k].front;
      _back -= _steps[k].back;
    }
  }

  /// A program that is not one: an opcode slot that names no instruction.
  function test_register_rejects_a_bytecode_that_encodes_no_program () public {
    (, , , bytes memory _bytecode) = load("preimage.rate4");

    // Slot 3 of instruction 0 is its opcode, one bit.
    uint256 _opcode = 8 * (3 * (_bytecode.length / 128));
    _bytecode[_opcode] = 0x03;
    vm.expectRevert(BytecodeShape.selector);
    verifier.register(_bytecode);
    vm.expectRevert(BytecodeShape.selector);
    verifier.register(new bytes(120));
  }
}

