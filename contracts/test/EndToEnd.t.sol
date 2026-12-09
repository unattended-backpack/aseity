// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Planner } from "../script/Planner.sol";
import { Codec } from "../src/machine/Codec.sol";
import { Machine, UnknownInbox, NotVerified } from "../src/machine/Machine.sol";
import { StageBus } from "../src/verifier/StageBus.sol";
import { StageEnd } from "../src/verifier/StageEnd.sol";
import { StageKeccak } from "../src/verifier/StageKeccak.sol";
import { StageRing } from "../src/verifier/StageRing.sol";
import { StageTables } from "../src/verifier/StageTables.sol";
import { StageWhir } from "../src/verifier/StageWhir.sol";
import { Verifier, Program } from "../src/verifier/Verifier.sol";
import { Test, console } from "forge-std/Test.sol";

/**
  @custom:benediction DEVS BENEDICAT ET PROTEGAT CONTRACTVM MEVM
  @title EndToEndTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The whole machine: messages posted to the inbox, the reference machine's run
  of them proven as roots of the proof tree (`cargo run --release -p settle`),
  each root verified through the coordinator in transactions under the gas cap,
  and the configuration settled. Then the roots that prove and must settle
  nothing: one over a message nobody posted, ones made for another contract and
  another chain, and settlements out of order.

  @custom:date December 9th, 2026.
*/
contract EndToEndTest is
  Test,
  Planner {

  /**
    A root as its prover hands it over.

    @param proof The proof's bytes.
    @param afterwards The hash of the configuration the root's step ends at.
    @param inbox The inbox accumulator of the messages the machine has consumed
      by the step's end.
    @param publicInput The root's public input.
    @param claim The claim the root defers on the program's stacked bytecode:
      its point, then its value.
  */
  struct Root {
    bytes proof;
    bytes32 afterwards;
    bytes32 inbox;
    bytes32 publicInput;
    uint256[] claim;
  }

  /// Where `cargo run --release -p settle` writes the roots and the session.
  string constant DIR = "../artifacts/settle/";

  /// The most gas a transaction's units may use.
  uint256 constant BUDGET = 12_000_000;

  /**
    The text of `session.json`: what was posted, and what each settlement must
    leave on chain.
  */
  string session;

  /// The machine under test.
  Machine machine;

  /// The program every root is of, from `first.json`.
  Program program;

  /// A test sends its transactions as itself: nothing to do before each.
  function beforeTransaction () internal override { }

  /**
    Reads the session, deploys the verifier and its stages, and puts the machine
    at the chain and address the roots were made for, at its genesis.
  */
  function setUp () public {
    session = vm.readFile(string.concat(DIR, "session.json"));
    string memory _first = vm.readFile(string.concat(DIR, "first.json"));
    program = Program({
      iv: vm.parseJsonBytes32(_first, ".iv"),
      logBytecode: vm.parseJsonUint(_first, ".log_bytecode"),
      root: vm.parseJsonBytes32(_first, ".root"),
      logInvRate: vm.parseJsonUint(_first, ".program_log_inv_rate")
    });
    verifier = new Verifier(
      new StageBus(), new StageTables(), new StageKeccak(), new StageRing(),
      new StageWhir(), new StageEnd()
    );

    /*
      The roots were made for one chain and one address: the machine is put
      there.
    */
    vm.chainId(vm.parseJsonUint(session, ".chain_id"));
    address _where = address(bytes20(vm.parseJsonBytes(session, ".contract")));
    deployCodeTo("Machine.sol:Machine", abi.encode(verifier, program), _where);
    machine = Machine(_where);
    assertEq(machine.domain(), vm.parseJsonBytes32(session, ".domain"));
    assertEq(machine.configuration(), vm.parseJsonBytes32(session, ".genesis"));
  }

  /**
    Reads the root `_name`: its proof from `<_name>.proof`, the rest from
    `<_name>.json`; checks that the root is of the machine's program.

    @param _name The root's name: `first`, `second`, `third`, `forged`,
      `othercontract` or `otherchain`.

    @return _ The root.
  */
  function root (
    string memory _name
  ) private view returns (Root memory) {
    Root memory _rOutput;
    string memory _json = vm.readFile(string.concat(DIR, _name, ".json"));
    _rOutput.proof = vm.readFileBinary(string.concat(DIR, _name, ".proof"));
    _rOutput.afterwards = vm.parseJsonBytes32(_json, ".after");
    _rOutput.inbox = vm.parseJsonBytes32(_json, ".inbox");
    _rOutput.publicInput = vm.parseJsonBytes32(_json, ".public_input");
    _rOutput.claim = vm.parseJsonUintArray(_json, ".claim");

    // Every root is of the one program.
    assertEq(vm.parseJsonBytes32(_json, ".iv"), program.iv);
    assertEq(vm.parseJsonBytes32(_json, ".root"), program.root);
    return _rOutput;
  }

  /**
    Posts the session's messages, in order, and checks the inbox's accumulator
    after each against the reference.
  */
  function post () private {
    bytes[] memory _programs = vm.parseJsonBytesArray(session, ".programs");
    bytes[] memory _inputs = vm.parseJsonBytesArray(session, ".inputs");
    bytes32[] memory _accumulators =
      vm.parseJsonBytes32Array(session, ".accumulators");
    for (uint256 k = 0; k < _programs.length; ++k) {
      assertEq(
        machine.post(_programs[k], _inputs[k]), _accumulators[k],
        "the inbox chains as the reference"
      );
    }
  }

  /**
    Verify a root through the coordinator: opened, then every transaction of its
    plan. Returns the link its session is known by.

    @param _r The root to verify.

    @return _ The link its session is known by: the first chunk's.
  */
  function verify (
    Root memory _r
  ) private returns (bytes32) {
    bytes memory _initial =
      verifier.initialStateCommitted(program, _r.publicInput, _r.claim);
    (Step[] memory _steps, uint256 _largest, uint256 _gasUsed) = this.plan(
      _r.proof, "", _initial, BUDGET
    );
    bytes32[] memory _link = this.links(_r.proof, _steps);
    bytes32 _id =
      verifier.openCommitted(program, _r.publicInput, _r.claim, _link[0]);
    (uint256 _widest, uint256 _total) = this.send(
      _r.proof, _id, _initial, _steps, _link
    );
    console.log(
      "  %d transactions, %d gas of units, largest unit %d", _steps.length,
      _gasUsed, _largest
    );
    console.log(
      "  calldata: largest transaction %d bytes, %d in all", _widest, _total
    );
    assertTrue(
      verifier.verifiedCommitted(
        verifier.programId(program), _r.publicInput, verifier.claimId(_r.claim),
        _link[0]
      )
    );
    return _link[0];
  }

  /**
    Settling the root's step under `_link` reverts with `_why`, and the
    machine's configuration does not move.

    @param _r The root whose step to settle.
    @param _link The link of the verification to settle by.
    @param _why The selector of the error the machine must revert with.
  */
  function refused (
    Root memory _r,
    bytes32 _link,
    bytes4 _why
  ) private {
    bytes32 _before = machine.configuration();
    vm.expectRevert(_why);
    machine.settle(_r.afterwards, _r.inbox, _r.claim, _link);
    assertEq(machine.configuration(), _before);
  }

  /**
    Hello World, an echo and the longest message there is, settled in three
    steps: the first stops inside Hello World, the second ends with the echo,
    the third consumes the longest message and stops inside it.
  */
  function test_three_messages_settle_in_three_steps () public {
    post();
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(session, ".configurations");
    bytes32[] memory _consumed =
      vm.parseJsonBytes32Array(session, ".consumed");
    Root memory _first = root("first");
    Root memory _second = root("second");
    Root memory _third = root("third");

    /*
      The contract states what the prover proved: its public input for this step
      is the root's.
    */
    assertEq(
      machine.publicInput(_first.afterwards, _first.inbox, _first.claim),
      _first.publicInput
    );
    assertEq(_first.inbox, _consumed[0]);

    // Verified, and until then nothing settles.
    refused(_first, bytes32(uint256(1)), NotVerified.selector);
    console.log("first");
    bytes32 _link = verify(_first);
    uint256 _gas = gasleft();
    machine.settle(_first.afterwards, _first.inbox, _first.claim, _link);
    console.log("  settle: %d gas of execution", _gas - gasleft());
    assertEq(machine.configuration(), _configurations[0]);

    /*
      The same root does not settle twice: the configuration it starts from is
      no longer the settled one.
    */
    refused(_first, _link, NotVerified.selector);
    assertEq(
      machine.publicInput(_second.afterwards, _second.inbox, _second.claim),
      _second.publicInput
    );
    console.log("second");
    _link = verify(_second);
    machine.settle(_second.afterwards, _second.inbox, _second.claim, _link);
    assertEq(machine.configuration(), _configurations[1]);
    assertEq(_second.inbox, _consumed[1]);

    /*
      The longest message: the proof that consumes it built its trees from
      65,534 posted bytes.
    */
    assertEq(
      machine.publicInput(_third.afterwards, _third.inbox, _third.claim),
      _third.publicInput
    );
    console.log("third");
    _link = verify(_third);
    machine.settle(_third.afterwards, _third.inbox, _third.claim, _link);
    assertEq(machine.configuration(), _configurations[2]);
    assertEq(
      _third.inbox, machine.inbox(), "every message posted was consumed"
    );

    // What was settled commits to what the machine wrote.
    bytes32[] memory _words =
      vm.parseJsonBytes32Array(session, ".final_words");
    bytes32[8] memory _eight;
    for (uint256 k = 0; k < 8; ++k) {
      _eight[k] = _words[k];
    }
    assertEq(Codec.configuration(_eight), machine.configuration());
    bytes memory _output = vm.parseJsonBytes(session, ".output");
    bytes memory _start = bytes("Hello World!\nlean");
    assertGt(
      _output.length, _start.length,
      "the longest message echoed some of its input"
    );
    for (uint256 k = 0; k < _start.length; ++k) {
      assertEq(_output[k], _start[k]);
    }
    bytes32 _accumulator;
    for (uint256 k = 0; k < _output.length; ++k) {
      _accumulator = Codec.hash(_accumulator, Codec.power(uint8(_output[k])));
    }
    assertEq(_accumulator, _words[1], "the output");
  }

  /// The second step does not settle before the first.
  function test_a_step_out_of_order_is_refused () public {
    post();
    Root memory _second = root("second");
    bytes32 _link = verify(_second);
    refused(_second, _link, NotVerified.selector);
  }

  /**
    A root over a message nobody posted proves and verifies. It settles nothing:
    its accumulator is none of the inbox's, and stated with one of the inbox's
    it is not what was verified.
  */
  function test_a_message_nobody_posted_is_refused () public {
    post();
    Root memory _forged = root("forged");
    bytes32 _link = verify(_forged);
    assertFalse(machine.held(_forged.inbox));
    refused(_forged, _link, UnknownInbox.selector);
    _forged.inbox = machine.inbox();
    refused(_forged, _link, NotVerified.selector);
    _forged.inbox = bytes32(0);
    refused(_forged, _link, NotVerified.selector);
  }

  /**
    The first step proven for another contract, and for another chain: verified,
    and not this machine's.
  */
  function test_a_root_for_another_contract_or_chain_is_refused () public {
    post();
    Root memory _first = root("first");
    string[2] memory _names = ["othercontract", "otherchain"];
    for (uint256 k = 0; k < _names.length; ++k) {
      Root memory _other = root(_names[k]);
      assertEq(_other.afterwards, _first.afterwards, "the same step");
      assertEq(_other.inbox, _first.inbox);
      assertTrue(_other.publicInput != _first.publicInput);
      bytes32 _link = verify(_other);
      refused(_other, _link, NotVerified.selector);
    }
  }

  /**
    A verification that is not finished, another claim, another destination:
    none settles.
  */
  function test_what_was_not_verified_is_refused () public {
    post();
    Root memory _first = root("first");
    bytes memory _initial =
      verifier.initialStateCommitted(program, _first.publicInput, _first.claim);
    (Step[] memory _steps, , ) = this.plan(_first.proof, "", _initial, BUDGET);
    bytes32[] memory _link = this.links(_first.proof, _steps);
    bytes32 _id =
      verifier.openCommitted(
        program, _first.publicInput, _first.claim, _link[0]
      );

    // Every transaction but the last.
    Step[] memory _most = new Step[](_steps.length - 1);
    for (uint256 k = 0; k < _most.length; ++k) {
      _most[k] = _steps[k];
    }
    this.send(_first.proof, _id, _initial, _most, _link);
    refused(_first, _link[0], NotVerified.selector);

    /*
      Finished: another claim or another destination is still not what was
      verified.
    */
    bytes32 _whole = verify2(_first, _steps, _link, _id, _initial);
    _first.claim[0] ^= 1;
    refused(_first, _whole, NotVerified.selector);
    _first.claim[0] ^= 1;
    bytes32 _afterwards = _first.afterwards;
    _first.afterwards = bytes32(uint256(_afterwards) ^ 1);
    refused(_first, _whole, NotVerified.selector);
    _first.afterwards = _afterwards;
    machine.settle(_first.afterwards, _first.inbox, _first.claim, _whole);
  }

  /**
    `ROOTS=<dir>:<name>,<name>`, the directory under `artifacts`: what the
    planner makes of each root there, a root of the tree's guest of any shape.
    Its transactions, the gas of its units and the largest of them.
  */
  function test_measure_roots () public view {
    string memory _spec = vm.envOr("ROOTS", string(""));
    if (bytes(_spec).length == 0) {
      return;
    }
    string[] memory _parts = vm.split(_spec, ":");
    string[] memory _names = vm.split(_parts[1], ",");
    for (uint256 k = 0; k < _names.length; ++k) {
      string memory _json =
        vm.readFile(
          string.concat("../artifacts/", _parts[0], "/", _names[k], ".json")
        );
      bytes memory _proof =
        vm.readFileBinary(
          string.concat("../artifacts/", _parts[0], "/", _names[k], ".proof")
        );
      Program memory p = Program({
        iv: vm.parseJsonBytes32(_json, ".iv"),
        logBytecode: vm.parseJsonUint(_json, ".log_bytecode"),
        root: vm.parseJsonBytes32(_json, ".root"),
        logInvRate: vm.parseJsonUint(_json, ".program_log_inv_rate")
      });
      bytes memory _initial =
        verifier.initialStateCommitted(
          p, vm.parseJsonBytes32(_json, ".public_input"),
          vm.parseJsonUintArray(_json, ".claim")
        );
      (Step[] memory _steps, uint256 _largest, uint256 _gasUsed) = this.plan(
        _proof, "", _initial, BUDGET
      );
      console.log(
        "%s: proof %d bytes, log memory %d", _names[k], _proof.length,
        vm.parseJsonUint(_json, ".log_memory")
      );
      console.log(
        "  %d transactions, %d gas of units, largest unit %d", _steps.length,
        _gasUsed, _largest
      );
    }
  }

  /**
    The last transaction of a session `send` took up to it.

    @param _r The root being verified.
    @param _steps The transactions, as `plan` returns them.
    @param _link The links, as `links` returns them.
    @param _id The session's id.
    @param _initial The state the first transaction starts from.

    @return _ The link its session is known by: the first chunk's.
  */
  function verify2 (
    Root memory _r,
    Step[] memory _steps,
    bytes32[] memory _link,
    bytes32 _id,
    bytes memory _initial
  ) private returns (bytes32) {
    (bytes memory _state, uint256 _front, uint256 _back) = this.replay(
      _r.proof, _initial, _steps, _steps.length - 1
    );
    this.last(
      _r.proof, _id, _state, _front, _back, _steps[_steps.length - 1],
      _link[_steps.length]
    );
    return _link[0];
  }

  /**
    The state, and the offsets into the proof from each end, after the first
    `_count` transactions of a plan, each computed as its stage runs it.
    External so that `_proof` is calldata.

    @param _proof The proof's bytes.
    @param _state The state the first transaction starts from.
    @param _steps The transactions, as `plan` returns them.
    @param _count How many transactions to run.

    @return _ The state after the `_count` transactions.
    @return _ The bytes read from the front of the proof by then.
    @return _ The end of the proof's unread back by then.
  */
  function replay (
    bytes calldata _proof,
    bytes memory _state,
    Step[] memory _steps,
    uint256 _count
  ) external view returns (bytes memory, uint256, uint256) {
    uint256 _frontOutput;
    uint256 _backOutput;
    _backOutput = _proof.length;
    for (uint256 k = 0; k < _count; ++k) {
      _state = verifier.stageOf(word(_state, 0)).run(
        _state, _proof[_frontOutput:_frontOutput + _steps[k].front],
        _proof[_backOutput - _steps[k].back:_backOutput], "", _steps[k].units
      );
      _frontOutput += _steps[k].front;
      _backOutput -= _steps[k].back;
    }
    return (_state, _frontOutput, _backOutput);
  }

  /**
    Sends one transaction to the coordinator: `_step`'s units from `_state`,
    reading the proof from `_front` and up to `_back`. External so that `_proof`
    is calldata.

    @param _proof The proof's bytes.
    @param _id The session's id.
    @param _state The state the transaction starts from.
    @param _front The bytes read from the front of the proof before the
      transaction.
    @param _back The end of the proof's unread back before the transaction.
    @param _step The transaction.
    @param _next The link of the next chunk, zero after the last.
  */
  function last (
    bytes calldata _proof,
    bytes32 _id,
    bytes memory _state,
    uint256 _front,
    uint256 _back,
    Step memory _step,
    bytes32 _next
  ) external {
    verifier.advance(
      _id, _state, _proof[_front:_front + _step.front],
      _proof[_back - _step.back:_back], "", _step.units, _next
    );
  }
}

