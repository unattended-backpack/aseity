// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Planner } from "../script/Planner.sol";
import { Hub, Step as Move, UnknownMachine, UnknownInbox, NotVerified, StepCount
 } from "../src/hub/Hub.sol";
import { TooLong } from "../src/machine/Codec.sol";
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
  @title HubTest
  @author Tim Clancy <tim-clancy.gwei>
  @custom:terry "Is this too much voodoo for the next ten centuries?"

  The hub with five machines of three kinds (two run Brainfuck, two hold coins,
  one holds shielded coins, whose leaves are zero-knowledge proofs): messages
  posted to each, interleaved; the reference machines' runs proven as roots of
  the hub's proof tree (`cargo run --release -p hubsettle`), a root over three
  machines of the three kinds, one over all five and one over a single machine;
  each root verified through the coordinator in transactions under the gas cap,
  and its machines settled by one call. Then what must settle nothing: a root
  over a message nobody posted to the machine, a shielded transaction nobody
  posted, one made for another hub, steps in another order, and a machine of
  another kind.

  @custom:date December 9th, 2026.
*/
contract HubTest is
  Test,
  Planner {

  /**
    A root as its prover hands it over.

    @param proof The proof's bytes.
    @param steps The machines' steps the root proves, in order.
    @param publicInput The root's public input.
    @param claim The claim the root defers on the program's stacked bytecode:
      its point, then its value.
  */
  struct Root {
    bytes proof;
    Move[] steps;
    bytes32 publicInput;
    uint256[] claim;
  }

  /// Where `cargo run --release -p hubsettle` writes the roots and the session.
  string constant DIR = "../artifacts/hub/";

  /// The most gas a transaction's units may use.
  uint256 constant BUDGET = 12_000_000;

  /**
    The text of `session.json`: what was posted, and what each settlement must
    leave on chain.
  */
  string session;

  /// The hub under test.
  Hub hub;

  /**
    The program every root is of: the hub guest's commitment, from `first.json`.
  */
  Program program;

  /// A test sends its transactions as itself: nothing to do before each.
  function beforeTransaction () internal override { }

  /**
    Reads the session, deploys the verifier and its stages, puts the hub at the
    chain and address the roots were made for, and creates the five machines.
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

    // The roots were made for one chain and one address: the hub is put there.
    vm.chainId(vm.parseJsonUint(session, ".chain_id"));
    address _where = address(bytes20(vm.parseJsonBytes(session, ".contract")));
    deployCodeTo("Hub.sol:Hub", abi.encode(verifier, program), _where);
    hub = Hub(_where);

    /*
      Five machines of three kinds. Two of a kind start from the one genesis:
      what tells them apart is where they settle.
    */
    bytes32[] memory _domains = vm.parseJsonBytes32Array(session, ".domains");
    bytes32[] memory _kinds = vm.parseJsonBytes32Array(session, ".apps");
    bytes32[] memory _geneses = vm.parseJsonBytes32Array(session, ".geneses");
    for (uint256 k = 0; k < _domains.length; ++k) {
      assertEq(hub.create(_kinds[k], _geneses[k], "machine"), k);
      assertEq(hub.domain(k), _domains[k]);
    }
    assertEq(hub.count(), 5);
    assertEq(_kinds[0], _kinds[2]);
    assertEq(_kinds[1], _kinds[3]);
    assertTrue(_kinds[0] != _kinds[1]);
    assertTrue(_kinds[4] != _kinds[0] && _kinds[4] != _kinds[1]);
  }

  /**
    Reads the root `_name`: its proof from `<_name>.proof`, its steps, public
    input and claim from `<_name>.land.json`; checks that `<_name>.json` names
    the hub's program and the same public input.

    @param _name The root's name: `first`, `second`, `third`, `forged` or
      `otherhub`.

    @return _ The root.
  */
  function root (
    string memory _name
  ) private view returns (Root memory) {
    Root memory _rOutput;
    string memory _json = vm.readFile(string.concat(DIR, _name, ".json"));
    string memory _land = vm.readFile(string.concat(DIR, _name, ".land.json"));
    _rOutput.proof = vm.readFileBinary(string.concat(DIR, _name, ".proof"));
    uint256[] memory _machines = vm.parseJsonUintArray(_land, ".machines");
    bytes32[] memory _afterwards = vm.parseJsonBytes32Array(_land, ".after");
    bytes32[] memory _inbox = vm.parseJsonBytes32Array(_land, ".inbox");
    _rOutput.steps = new Move[](_machines.length);
    for (uint256 k = 0; k < _machines.length; ++k) {
      _rOutput.steps[k] = Move({
        machine: _machines[k],
        afterwards: _afterwards[k],
        consumed: _inbox[k]
      });
    }
    _rOutput.publicInput = vm.parseJsonBytes32(_land, ".public_input");
    _rOutput.claim = vm.parseJsonUintArray(_land, ".claim");

    /*
      Every root is of the one program, whatever kinds of machine are beneath
      it.
    */
    assertEq(vm.parseJsonBytes32(_json, ".iv"), program.iv);
    assertEq(vm.parseJsonBytes32(_json, ".root"), program.root);
    assertEq(vm.parseJsonBytes32(_json, ".public_input"), _rOutput.publicInput);
    return _rOutput;
  }

  /**
    Posts the session's eleven messages, in order, and checks each inbox's
    accumulator against the reference.
  */
  function post () private {
    uint256[] memory _machines =
      vm.parseJsonUintArray(session, ".post_machine");
    bytes[] memory _former = vm.parseJsonBytesArray(session, ".post_first");
    bytes[] memory _latter = vm.parseJsonBytesArray(session, ".post_second");
    bytes32[] memory _accumulators =
      vm.parseJsonBytes32Array(session, ".accumulators");
    for (uint256 k = 0; k < _machines.length; ++k) {
      assertEq(
        hub.post(_machines[k], _former[k], _latter[k]), _accumulators[k],
        "an inbox chains as the reference"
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
    The hash of a machine's settled configuration.

    @param _machine The machine's index.

    @return _ The configuration's hash.
  */
  function configuration (
    uint256 _machine
  ) private view returns (bytes32) {
    bytes32 _valueOutput;
    (, _valueOutput, , ) = hub.machines(_machine);
    return _valueOutput;
  }

  /**
    Settling `_steps` reverts with `_why`, and no machine's configuration moves.

    @param _steps The steps to settle.
    @param _claim The claim the root defers.
    @param _link The link of the verification to settle by.
    @param _why The selector of the error the hub must revert with.
  */
  function refused (
    Move[] memory _steps,
    uint256[] memory _claim,
    bytes32 _link,
    bytes4 _why
  ) private {
    bytes32[5] memory _before = [
      configuration(0), configuration(1), configuration(2), configuration(3),
      configuration(4)
    ];
    vm.expectRevert(_why);
    hub.settle(_steps, _claim, _link);
    for (uint256 k = 0; k < 5; ++k) {
      assertEq(configuration(k), _before[k]);
    }
  }

  /**
    Fourteen messages, five machines of three kinds, three settlements, each one
    root and one call: the first over a Brainfuck machine, a coins machine and
    the shielded machine, the second over all five, the third over one.
  */
  function test_machines_of_three_kinds_settle_under_one_root () public {
    post();
    Root memory _first = root("first");
    Root memory _second = root("second");
    Root memory _third = root("third");
    assertEq(_first.steps.length, 3);
    assertEq(_second.steps.length, 5);
    assertEq(_third.steps.length, 1);

    /*
      The contract states what the prover proved: its public input for these
      steps is the root's.
    */
    assertEq(hub.publicInput(_first.steps, _first.claim), _first.publicInput);

    // Verified, and until then nothing settles.
    refused(
      _first.steps, _first.claim, bytes32(uint256(1)), NotVerified.selector
    );
    console.log("first: three machines of three kinds");
    bytes32 _link = verify(_first);

    /*
      The steps in another order are another root's, and so is one step of the
      three.
    */
    Move[] memory _swapped = new Move[](3);
    (_swapped[0], _swapped[1], _swapped[2]) =
      (_first.steps[1], _first.steps[0], _first.steps[2]);
    refused(_swapped, _first.claim, _link, NotVerified.selector);
    Move[] memory _half = new Move[](1);
    _half[0] = _first.steps[0];
    refused(_half, _first.claim, _link, NotVerified.selector);
    uint256 _gas = gasleft();
    hub.settle(_first.steps, _first.claim, _link);
    console.log("  settle: %d gas of execution", _gas - gasleft());
    assertEq(configuration(0), _first.steps[0].afterwards);
    assertEq(configuration(1), _first.steps[1].afterwards);
    assertEq(_first.steps[2].machine, 4);
    assertEq(configuration(4), _first.steps[2].afterwards);

    /*
      The same root does not settle twice: the configurations it starts from are
      no longer the settled ones.
    */
    refused(_first.steps, _first.claim, _link, NotVerified.selector);
    assertEq(
      hub.publicInput(_second.steps, _second.claim), _second.publicInput
    );
    console.log("second: five machines");
    _link = verify(_second);
    _gas = gasleft();
    hub.settle(_second.steps, _second.claim, _link);
    console.log("  settle: %d gas of execution", _gas - gasleft());
    assertEq(hub.publicInput(_third.steps, _third.claim), _third.publicInput);
    console.log("third: one machine");
    _link = verify(_third);
    hub.settle(_third.steps, _third.claim, _link);
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(session, ".configurations");
    bytes32[] memory _inboxes = vm.parseJsonBytes32Array(session, ".inboxes");
    uint256[5] memory _posted = [uint256(2), 3, 3, 3, 3];
    for (uint256 k = 0; k < 5; ++k) {
      (, bytes32 _settled, bytes32 _inbox, uint256 _messages) = hub.machines(k);
      assertEq(
        _settled, _configurations[k],
        "a machine settled where the reference stands"
      );
      assertEq(_inbox, _inboxes[k]);
      assertEq(_messages, _posted[k]);
    }
  }

  /// Roots that prove and settle nothing.
  function test_roots_the_hub_refuses () public {
    post();
    Root memory _first = root("first");

    /*
      Over a message nobody posted to machine 1: its accumulator is none that
      inbox held. It is one machine 3's inbox held (the same message, sent
      there), which is no help to it.
    */
    Root memory _forged = root("forged");
    assertEq(_forged.steps[0].machine, 1);
    assertTrue(hub.held(3, _forged.steps[0].consumed));
    assertFalse(hub.held(1, _forged.steps[0].consumed));
    refused(
      _forged.steps, _forged.claim, bytes32(uint256(1)), UnknownInbox.selector
    );

    /*
      A shielded transaction nobody posted to machine 4: its data is the message
      its leaf consumed, so its accumulator is none that inbox held.
    */
    Root memory _unposted = root("unposted");
    assertEq(_unposted.steps[0].machine, 4);
    assertFalse(hub.held(4, _unposted.steps[0].consumed));
    refused(
      _unposted.steps, _unposted.claim, bytes32(uint256(1)),
      UnknownInbox.selector
    );

    /*
      Made for another hub: it verifies as what it is, and this hub states
      another public input.
    */
    Root memory _elsewhere = root("otherhub");
    assertTrue(
      hub.publicInput(_elsewhere.steps, _elsewhere.claim) !=
      _elsewhere.publicInput
    );
    console.log("otherhub");
    bytes32 _link = verify(_elsewhere);
    refused(_elsewhere.steps, _elsewhere.claim, _link, NotVerified.selector);

    /*
      A machine of another kind (a coins machine, as it happens), from machine 0's
      genesis, sent machine 0's messages: machine 0's steps are not its own,
      under any name.
    */
    uint256 _other =
      hub.create(
        vm.parseJsonBytes32Array(session, ".apps")[1],
        vm.parseJsonBytes32Array(session, ".geneses")[0], "other"
      );
    uint256[] memory _machines =
      vm.parseJsonUintArray(session, ".post_machine");
    bytes[] memory _former = vm.parseJsonBytesArray(session, ".post_first");
    bytes[] memory _latter = vm.parseJsonBytesArray(session, ".post_second");
    for (uint256 k = 0; k < _machines.length; ++k) {
      if (_machines[k] == 0) {
        hub.post(_other, _former[k], _latter[k]);
      }
    }
    console.log("first");
    _link = verify(_first);

    /*
      A copy: a struct in memory is a reference, and the root's own steps are
      settled below.
    */
    Move[] memory _renamed = new Move[](2);
    _renamed[0] = Move({
      machine: _other,
      afterwards: _first.steps[0].afterwards,
      consumed: _first.steps[0].consumed
    });
    _renamed[1] = _first.steps[1];
    assertTrue(
      hub.held(_other, _renamed[0].consumed),
      "the other machine holds the same accumulator"
    );
    refused(_renamed, _first.claim, _link, NotVerified.selector);

    // Steps that name no machine, none at all, and more than a root holds.
    _renamed[0].machine = _other + 1;
    refused(_renamed, _first.claim, _link, UnknownMachine.selector);
    refused(new Move[](0), _first.claim, _link, StepCount.selector);
    Move[] memory _many = new Move[](17);
    for (uint256 k = 0; k < _many.length; ++k) {
      _many[k] = _first.steps[0];
    }
    refused(_many, _first.claim, _link, StepCount.selector);

    // The root itself still settles.
    hub.settle(_first.steps, _first.claim, _link);
    assertEq(configuration(0), _first.steps[0].afterwards);
  }

  /**
    A machine listed twice takes its second step from where the first left it,
    and a post names a machine.
  */
  function test_posts_and_repeated_steps () public {
    vm.expectRevert(UnknownMachine.selector);
    hub.post(5, "", "");
    bytes memory _over = new bytes(32768);
    vm.expectRevert(TooLong.selector);
    hub.post(0, _over, "");
    vm.expectRevert(TooLong.selector);
    hub.post(1, "", _over);
    post();
    Root memory _first = root("first");
    Root memory _second = root("second");

    /*
      Machine 0's two steps, in one list: the statement of the second starts at
      the end of the first.
    */
    Move[] memory _twice = new Move[](2);
    _twice[0] = _first.steps[0];
    _twice[1] = _second.steps[3];
    assertEq(_twice[0].machine, 0);
    assertEq(_twice[1].machine, 0);
    bytes32 _chained = hub.publicInput(_twice, _first.claim);
    Move[] memory _once = new Move[](1);
    _once[0] = _second.steps[3];
    assertTrue(hub.publicInput(_once, _first.claim) != _chained);

    // The words of a list of one and of two differ by more than their count.
    bytes32[] memory _one = new bytes32[](1);
    bytes32[] memory _two = new bytes32[](2);
    _one[0] = bytes32(uint256(7));
    _two[0] = bytes32(uint256(7));
    assertTrue(hub.list(_one) != hub.list(_two));
  }
}

