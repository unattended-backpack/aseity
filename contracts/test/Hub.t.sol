// SPDX-License-Identifier: LicenseRef-(SEPPUKU WITH VPL) WITH AGPL-3.0-only
pragma solidity ^0.8.31;

import { Planner } from "../script/Planner.sol";
import {
  Fact, Hub, Step as Move, Entry, UnknownMachine, UnknownRun, EmptyQueue, BadEntry,
  NothingSettled, NotVerified, StepCount, Route } from "../src/hub/Hub.sol";
import {
  MachineVault, Envelope, Paid
} from "../src/hub/MachineVault.sol";
import { MachineFact } from "../src/hub/MachineFact.sol";
import { Codec, TooLong } from "../src/machine/Codec.sol";
import { Shapes } from "./Shapes.sol";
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
  one holds shielded coins), each created by its vault: messages posted through
  the vaults, interleaved, some with ether; the reference machines' runs proven
  as roots of the hub's proof tree (`cargo run --release -p hubsettle`), a root
  over two machines, one over all five and one over a single machine, each
  consuming queued messages; then a root over the two coins machines and the
  shielded one consuming messages nobody posted, witnessed by the runs staged
  for them. The shielded machine passes the junk posted to it, makes Carol's
  note from her deposit, and applies her payment, whose zero-knowledge proof
  never reaches the chain: the root answers for it. Each root is verified
  through the coordinator in transactions under the gas cap, and its machines
  settled by one call (`settleTree`, in the canonical tree). Then the ether
  comes out: each configuration pinned, and every exit paid by its vault. Then
  what settles nothing: a run never staged, a root made for another hub, steps
  in another order, a machine of another kind; a step whose machine moved
  first, skipped while the rest apply; and the deadline that holds back
  off-chain messages while a queued one has waited too long.

  @custom:date December 11th, 2026.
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

  /// Each machine's vault, which created it and alone posts to it.
  MachineVault[] vaults;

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
      Five machines of three kinds, each created by its vault from the kind's
      word. Two of a kind start from the one genesis: what tells them apart is
      where they settle.
    */
    bytes32[] memory _domains = vm.parseJsonBytes32Array(session, ".domains");
    bytes32[] memory _kinds = vm.parseJsonBytes32Array(session, ".apps");
    bytes32[] memory _geneses = vm.parseJsonBytes32Array(session, ".geneses");
    bytes32[] memory _words = vm.parseJsonBytes32Array(session, ".app_words");
    for (uint256 k = 0; k < _domains.length; ++k) {
      MachineVault _vault = new MachineVault(hub, _kinds[k], _words[k], "machine", bytes32(0), new bytes32[](0));
      vaults.push(_vault);
      assertEq(_vault.machine(), k);
      assertEq(hub.creators(k), address(_vault));
      assertEq(_vault.genesis(_words[k]), _geneses[k]);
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

    @param _name The root's name.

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
    bytes32[] memory _before = vm.parseJsonBytes32Array(_land, ".before");
    bytes32[] memory _afterwards = vm.parseJsonBytes32Array(_land, ".after");
    bytes32[] memory _inbox = vm.parseJsonBytes32Array(_land, ".inbox");
    uint256[] memory _queue = vm.parseJsonUintArray(_land, ".queue");
    bool[] memory _batched = vm.parseJsonBoolArray(_land, ".batched");
    _rOutput.steps = new Move[](_machines.length);
    for (uint256 k = 0; k < _machines.length; ++k) {
      _rOutput.steps[k] = Move({
        machine: _machines[k],
        before: _before[k],
        afterwards: _afterwards[k],
        consumed: _inbox[k],
        queue: _queue[k],
        batched: _batched[k]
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
    Stages the runs of the root `_name`, as `<_name>.land.json` lists their
    calls; a call whose run is recorded already is not sent again. Returns the
    gas the calls took, and the calldata they carried.

    @param _name The root's name.

    @return _gas The gas of execution the calls took.
    @return _bytes The calldata they carried.
  */
  function stage (
    string memory _name
  ) private returns (uint256 _gas, uint256 _bytes) {
    string memory _land = vm.readFile(string.concat(DIR, _name, ".land.json"));
    bytes[] memory _data = vm.parseJsonBytesArray(_land, ".stage_data");
    bytes32[] memory _keys = vm.parseJsonBytes32Array(_land, ".stage_keys");
    for (uint256 k = 0; k < _data.length; ++k) {
      if (hub.staged(_keys[k])) {
        continue;
      }
      uint256 _left = gasleft();
      (bool _ok, ) = address(hub).call(_data[k]);
      _gas += _left - gasleft();
      _bytes += _data[k].length;
      assertTrue(_ok, "a run stages");
      assertTrue(hub.staged(_keys[k]), "the run's key is recorded");
    }
  }

  /**
    Posts the session's messages through the machines' vaults, in order, each
    sent by the account and with the ether the session gave it, and checks each
    commitment against the reference.
  */
  function post () private {
    uint256[] memory _machines =
      vm.parseJsonUintArray(session, ".post_machine");
    bytes[] memory _former = vm.parseJsonBytesArray(session, ".post_first");
    bytes[] memory _latter = vm.parseJsonBytesArray(session, ".post_second");
    address[] memory _origins = vm.parseJsonAddressArray(session, ".post_origin");
    bytes32[] memory _values = vm.parseJsonBytes32Array(session, ".post_value");
    bytes32[] memory _commitments =
      vm.parseJsonBytes32Array(session, ".commitments");
    for (uint256 k = 0; k < _machines.length; ++k) {
      uint256 _value = uint256(_values[k]);
      hoax(_origins[k], _value);
      assertEq(
        vaults[_machines[k]].post{ value: _value }(_former[k], _latter[k]),
        _commitments[k],
        "a message commits as the reference"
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
    Stage, verify and settle the root `_name`.

    @param _name The root's name.

    @return _ The root.
  */
  function land (
    string memory _name
  ) private returns (Root memory) {
    Root memory _r = root(_name);
    stage(_name);
    console.log(_name);
    bytes32 _link = verify(_r);
    settle(_r.steps, _r.claim, _link);
    return _r;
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
    (, _valueOutput, , , ) = hub.machines(_machine);
    return _valueOutput;
  }

  /**
    Settle `_steps` by `settleTree`, in the canonical tree the roots were
    proven in, with no fact.

    @param _steps The steps.
    @param _claim The claim the root defers.
    @param _link The link of the verification to settle by.
  */
  function settle (
    Move[] memory _steps,
    uint256[] memory _claim,
    bytes32 _link
  ) private {
    hub.settleTree(
      _steps, new Fact[](0), Shapes.canonical(_steps.length), _claim, _link, new Route[](0), new bytes32[][](0)
    );
  }

  /**
    The public input of a root over `_steps` in the canonical tree, with no
    fact.

    @param _steps The steps.
    @param _claim The claim the root defers.

    @return _ The public input.
  */
  function publicInput (
    Move[] memory _steps,
    uint256[] memory _claim
  ) private view returns (bytes32) {
    return hub.publicInputTree(
      _steps, new Fact[](0), Shapes.canonical(_steps.length), _claim
    );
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
    settle(_steps, _claim, _link);
    for (uint256 k = 0; k < 5; ++k) {
      assertEq(configuration(k), _before[k]);
    }
  }

  /**
    Twelve messages, five machines of three kinds, three settlements of queued
    messages, each one root and one call: the first over a Brainfuck machine and
    a coins machine, the second over all five, the third over one. Then a fourth
    over the two coins machines, the shielded one and a Brainfuck machine, of
    messages carried by their runs.
  */
  function test_machines_of_three_kinds_settle_under_one_root () public {
    post();
    Root memory _first = root("first");
    Root memory _second = root("second");
    Root memory _third = root("third");
    assertEq(_first.steps.length, 2);
    assertEq(_second.steps.length, 5);
    assertEq(_third.steps.length, 1);

    /*
      The contract states what the prover proved: its public input for these
      steps is the root's.
    */
    assertEq(publicInput(_first.steps, _first.claim), _first.publicInput);

    // Verified, and until then nothing settles.
    refused(
      _first.steps, _first.claim, bytes32(uint256(1)), NotVerified.selector
    );
    console.log("first: two machines");
    bytes32 _link = verify(_first);

    /*
      The steps in another order are another root's, and so is one step of the
      two.
    */
    Move[] memory _swapped = new Move[](2);
    (_swapped[0], _swapped[1]) = (_first.steps[1], _first.steps[0]);
    refused(_swapped, _first.claim, _link, NotVerified.selector);
    Move[] memory _half = new Move[](1);
    _half[0] = _first.steps[0];
    refused(_half, _first.claim, _link, NotVerified.selector);

    /*
      Verified, and its runs never staged: each is the queue's own, which the
      hub walks itself, so both steps apply with no staging call.
    */
    uint256 _gas = gasleft();
    settle(_first.steps, _first.claim, _link);
    console.log("  settle: %d gas of execution", _gas - gasleft());
    assertEq(configuration(0), _first.steps[0].afterwards);
    assertEq(configuration(1), _first.steps[1].afterwards);

    // The same root does not settle twice: its machines stand elsewhere.
    refused(_first.steps, _first.claim, _link, NothingSettled.selector);
    assertEq(
      publicInput(_second.steps, _second.claim), _second.publicInput
    );
    land("second");
    land("third");
    bytes32[] memory _configurations =
      vm.parseJsonBytes32Array(session, ".configurations");
    bytes32[] memory _inboxes = vm.parseJsonBytes32Array(session, ".inboxes");
    uint256[] memory _queues = vm.parseJsonUintArray(session, ".queues");
    uint256[5] memory _posted = [uint256(2), 3, 3, 3, 2];
    for (uint256 k = 0; k < 5; ++k) {
      (
        , bytes32 _settled, bytes32 _inbox, uint256 _messages, uint256 _taken
      ) = hub.machines(k);
      assertEq(
        _settled, _configurations[k],
        "a machine settled where the reference stands"
      );
      // Machine 0 is done; the others move again in the fourth.
      if (k == 0) {
        assertEq(_inbox, _inboxes[k]);
        assertEq(_taken, _queues[k]);
      }
      assertEq(_messages, _posted[k]);
      assertEq(_taken, _posted[k], "every queued message consumed");
    }

    /*
      The fourth: two coins machines, the shielded one and Brainfuck machine
      2, each consuming messages that were never posted. Machine 1's run
      carries a witnessed transfer and a witnessed withdrawal; machine 3's a
      witnessed transfer; machine 4's Carol's witnessed payment, which pays
      ether out; machine 2's a private message, whose program and input only
      its poster saw, carried by the tape it leaves. A witnessed transfer's
      signature is not on the chain, nor a shielded transaction's proof, nor
      the private message's program: the root answers for all three.
    */
    Root memory _fourth = root("fourth");
    assertEq(_fourth.steps.length, 4);
    assertTrue(
      _fourth.steps[0].batched && _fourth.steps[1].batched &&
      _fourth.steps[2].batched && _fourth.steps[3].batched
    );
    (uint256 _gasStaged, uint256 _bytesStaged) = stage("fourth");

    /*
      A run's end and whether it carried anything not queued are what the
      contract walked, not a settler's word: another queue position, or the
      flag cleared, names no run staged.
    */
    Move memory _lied = _fourth.steps[0];
    assertEq(hub.hindrance(_lied, new bytes32[](0)), 0);
    _lied.queue += 1;
    assertEq(hub.hindrance(_lied, new bytes32[](0)), 2);
    _lied.queue -= 1;
    _lied.batched = false;
    assertEq(hub.hindrance(_lied, new bytes32[](0)), 2);
    _lied.batched = true;
    console.log(
      "fourth: staging 6 off-chain messages, %d gas of execution, %d bytes",
      _gasStaged, _bytesStaged
    );
    _link = verify(_fourth);
    settle(_fourth.steps, _fourth.claim, _link);
    bytes32[] memory _fourths =
      vm.parseJsonBytes32Array(session, ".fourth_configurations");
    assertEq(configuration(1), _fourths[0]);
    assertEq(configuration(3), _fourths[1]);
    assertEq(configuration(4), _fourths[2]);
    assertEq(configuration(2), _fourths[3]);
    uint256[4] memory _moved = [uint256(1), 3, 4, 2];
    for (uint256 k = 0; k < 4; ++k) {
      (, , bytes32 _inbox, , uint256 _taken) = hub.machines(_moved[k]);
      assertEq(_inbox, _inboxes[_moved[k]]);
      assertEq(_taken, _queues[_moved[k]]);
    }
  }

  /**
    A root that leaves machine 2 partway through its private message, after its
    first segment. The run that stages the message is staged, and still the
    step does not apply: a span that ends partway through a message states an
    inbox no run consumes. The machine stays where it was, and the whole run
    settles after.
  */
  function test_no_root_leaves_a_machine_partway_through_a_message () public {
    post();
    land("first");
    land("second");
    land("third");
    Root memory _midrun = root("midrun");
    bytes32 _before = configuration(2);
    assertEq(_midrun.steps[0].before, _before);
    stage("midrun");
    assertEq(hub.hindrance(_midrun.steps[0], new bytes32[](0)), 2);
    bytes32 _link = verify(_midrun);
    refused(_midrun.steps, _midrun.claim, _link, NothingSettled.selector);
    assertEq(configuration(2), _before);
    land("fourth");
    assertEq(
      configuration(2),
      vm.parseJsonBytes32Array(session, ".fourth_configurations")[3]
    );
  }

  /**
    A root over two machines, one of which another root moved first: the step
    that still applies settles, and the other is skipped.
  */
  function test_steps_that_still_apply_settle () public {
    post();
    land("first");
    land("second");
    land("third");
    land("fourth3");
    Root memory _fourth = root("fourth");
    assertEq(configuration(3), _fourth.steps[1].afterwards);
    stage("fourth");
    bytes32 _link = verify(_fourth);
    vm.expectEmit(true, false, false, true, address(hub));
    emit Hub.Skipped(3, _fourth.steps[1].before, 1);
    settle(_fourth.steps, _fourth.claim, _link);
    assertEq(configuration(1), _fourth.steps[0].afterwards);
    refused(_fourth.steps, _fourth.claim, _link, NothingSettled.selector);
  }

  /**
    A queued message that has waited past the deadline holds back every run of
    its machine that carries anything else, and none that carries only queued
    messages; other machines settle as they would.
  */
  function test_the_deadline_holds_back_offchain_messages () public {
    post();
    land("first");
    land("second");
    land("third");
    Root memory _fourth = root("fourth");
    stage("fourth");
    bytes32 _link = verify(_fourth);
    bytes32 _waiting = vaults[1].post(hex"77", "");
    uint256 _state = vm.snapshotState();

    // Within the deadline: both steps apply.
    vm.warp(block.timestamp + hub.DEADLINE());
    settle(_fourth.steps, _fourth.claim, _link);
    assertEq(configuration(1), _fourth.steps[0].afterwards);
    assertEq(configuration(3), _fourth.steps[1].afterwards);
    vm.revertToState(_state);

    // Past it: machine 1's step waits, machine 3's applies.
    vm.warp(block.timestamp + hub.DEADLINE() + 1);
    vm.expectEmit(true, false, false, true, address(hub));
    emit Hub.Skipped(1, _fourth.steps[0].before, 3);
    settle(_fourth.steps, _fourth.claim, _link);
    assertEq(configuration(1), _fourth.steps[0].before);
    assertEq(configuration(3), _fourth.steps[1].afterwards);

    // A run of the queued message alone is not held back.
    (, bytes32 _settled, bytes32 _inbox, , uint256 _taken) = hub.machines(1);
    Entry[] memory _queued = new Entry[](1);
    _queued[0] = Entry({ kind: 0, first: "", second: "" });
    (bytes32 _reached, uint256 _queue, bool _batched) =
      hub.stage(1, _inbox, _taken, _inbox, _taken, false, _queued);
    assertEq(_reached, keccak256(abi.encode(_inbox, _waiting)));
    assertFalse(_batched);
    Move memory _clearing = Move({
      machine: 1, before: _settled, afterwards: bytes32(0),
      consumed: _reached, queue: _queue, batched: false
    });
    assertEq(hub.hindrance(_clearing, new bytes32[](0)), 0);
  }

  /// Roots that prove and settle nothing as they are.
  function test_roots_the_hub_refuses () public {
    post();
    Root memory _first = root("first");

    /*
      Over a message nobody posted to machine 1 and nobody staged: verified, it
      settles nothing. Staged as a run carrying it whole, it is an off-chain
      message like any other, and settles.
    */
    Root memory _forged = root("forged");
    assertEq(_forged.steps[0].machine, 1);
    console.log("forged");
    bytes32 _link = verify(_forged);
    refused(_forged.steps, _forged.claim, _link, NothingSettled.selector);
    uint256 _state = vm.snapshotState();
    stage("forged");
    settle(_forged.steps, _forged.claim, _link);
    assertEq(configuration(1), _forged.steps[0].afterwards);
    vm.revertToState(_state);

    /*
      Made for another hub: it verifies as what it is, and this hub states
      another public input.
    */
    Root memory _elsewhere = root("otherhub");
    assertTrue(
      publicInput(_elsewhere.steps, _elsewhere.claim) !=
      _elsewhere.publicInput
    );
    console.log("otherhub");
    _link = verify(_elsewhere);
    refused(_elsewhere.steps, _elsewhere.claim, _link, NotVerified.selector);

    /*
      A machine of another kind (a coins machine, as it happens), from machine 0's
      genesis, sent machine 0's messages: machine 0's steps are not its own,
      under any name.
    */
    uint256 _other =
      hub.create(
        vm.parseJsonBytes32Array(session, ".apps")[1],
        vm.parseJsonBytes32Array(session, ".geneses")[0], "other", bytes32(0)
      );
    uint256[] memory _machines =
      vm.parseJsonUintArray(session, ".post_machine");
    bytes[] memory _former = vm.parseJsonBytesArray(session, ".post_first");
    bytes[] memory _latter = vm.parseJsonBytesArray(session, ".post_second");
    address[] memory _origins = vm.parseJsonAddressArray(session, ".post_origin");
    bytes32[] memory _values = vm.parseJsonBytes32Array(session, ".post_value");
    for (uint256 k = 0; k < _machines.length; ++k) {
      if (_machines[k] == 0) {
        hub.post(
          _other, _origins[k], uint256(_values[k]), _former[k], _latter[k]
        );
      }
    }
    stage("first");
    console.log("first");
    _link = verify(_first);

    /*
      A copy: a struct in memory is a reference, and the root's own steps are
      settled below.
    */
    Move[] memory _renamed = new Move[](2);
    Move memory _zero = _first.steps[0];
    _renamed[0] = Move({
      machine: _other, before: _zero.before, afterwards: _zero.afterwards,
      consumed: _zero.consumed, queue: _zero.queue, batched: _zero.batched
    });
    _renamed[1] = _first.steps[1];
    refused(_renamed, _first.claim, _link, NotVerified.selector);

    /*
      Steps that name no machine, and none at all. Seventeen, one more than a
      bundle, are a tree like any other: no root of them was verified.
    */
    _renamed[0].machine = _other + 1;
    refused(_renamed, _first.claim, _link, UnknownMachine.selector);
    refused(new Move[](0), _first.claim, _link, StepCount.selector);
    Move[] memory _many = new Move[](17);
    for (uint256 k = 0; k < _many.length; ++k) {
      _many[k] = _first.steps[0];
    }
    refused(_many, _first.claim, _link, NotVerified.selector);

    // The root itself still settles.
    settle(_first.steps, _first.claim, _link);
    assertEq(configuration(0), _first.steps[0].afterwards);
  }

  /// What a post and a staging refuse, and what a run's labels do not bind.
  function test_posts_and_runs () public {
    vm.expectRevert(UnknownMachine.selector);
    hub.post(5, address(0), 0, "", "");
    bytes memory _over = new bytes(32768);
    vm.expectRevert(TooLong.selector);
    vaults[0].post(_over, "");
    vm.expectRevert(TooLong.selector);
    vaults[1].post("", _over);
    post();
    bytes[] memory _former = vm.parseJsonBytesArray(session, ".post_first");
    bytes[] memory _latter = vm.parseJsonBytesArray(session, ".post_second");

    Entry[] memory _one = new Entry[](1);
    _one[0] = Entry({ kind: 0, first: "", second: "" });
    vm.expectRevert(UnknownMachine.selector);
    hub.stage(9, 0, 0, 0, 0, false, _one);
    // A run extended from where no run was recorded.
    vm.expectRevert(UnknownRun.selector);
    hub.stage(1, 0, 0, bytes32(uint256(1)), 1, false, _one);
    // Queued messages beyond the queue: machine 0 holds two.
    Entry[] memory _three = new Entry[](3);
    for (uint256 k = 0; k < 3; ++k) {
      _three[k] = Entry({ kind: 0, first: "", second: "" });
    }
    vm.expectRevert(EmptyQueue.selector);
    hub.stage(0, 0, 0, 0, 0, false, _three);
    // Entries of no kind, or with bytes their kind has none of.
    _one[0] = Entry({ kind: 4, first: "", second: "" });
    vm.expectRevert(BadEntry.selector);
    hub.stage(1, 0, 0, 0, 0, false, _one);
    // A reveal holds the commitment it opens and the entry it claims, 64 bytes, and nothing else.
    _one[0] = Entry({ kind: 3, first: hex"01", second: hex"01" });
    vm.expectRevert(BadEntry.selector);
    hub.stage(1, 0, 0, 0, 0, false, _one);
    _one[0] = Entry({ kind: 3, first: hex"01", second: abi.encodePacked(keccak256("c")) });
    vm.expectRevert(BadEntry.selector);
    hub.stage(1, 0, 0, 0, 0, false, _one);
    {
      bytes32 _c = keccak256("a private message's commitment");
      _one[0] = Entry({ kind: 3, first: hex"4b", second: abi.encodePacked(_c, uint256(7)) });
      (bytes32 _revealed, uint256 _revealedQueue, bool _revealedBatched) =
        hub.stage(1, 0, 0, 0, 0, false, _one);
      bytes32 _flat = keccak256(bytes.concat(bytes1(0x4b), new bytes(271), bytes8(uint64(0x0100000000000000)), new bytes(24)));
      bytes32 _tag = bytes32(bytes8("pcs/rvel"));
      bytes32 _named = keccak256(abi.encodePacked(keccak256(abi.encodePacked(_c, _tag)), uint256(7)));
      assertEq(_revealed, keccak256(abi.encodePacked(bytes32(0), keccak256(abi.encodePacked(_flat, _named)))), "a reveal commits to its stream and to H(H(c, REVEALED), n)");
      assertEq(_revealedQueue, 0);
      assertTrue(_revealedBatched, "a reveal is no queued message");
    }
    _one[0] = Entry({ kind: 0, first: hex"01", second: "" });
    vm.expectRevert(BadEntry.selector);
    hub.stage(1, 0, 0, 0, 0, false, _one);
    _one[0] = Entry({ kind: 2, first: hex"01", second: hex"01" });
    vm.expectRevert(BadEntry.selector);
    hub.stage(1, 0, 0, 0, 0, false, _one);
    _one[0] = Entry({ kind: 1, first: _over, second: "" });
    vm.expectRevert(TooLong.selector);
    hub.stage(1, 0, 0, 0, 0, false, _one);

    /*
      Machine 1's first queued message, and the same bytes carried whole: two
      accumulators, two runs. The queued copy commits its origin and its
      value; the whole copy commits neither, and is an ordinary message of no
      origin and no value.
    */
    _one[0] = Entry({ kind: 0, first: "", second: "" });
    (bytes32 _queuedAt, uint256 _queuedQueue, bool _queuedBatched) =
      hub.stage(1, 0, 0, 0, 0, false, _one);
    _one[0] = Entry({ kind: 1, first: _former[1], second: _latter[1] });
    (bytes32 _wholeAt, uint256 _wholeQueue, bool _wholeBatched) =
      hub.stage(1, 0, 0, 0, 0, false, _one);
    assertTrue(_queuedAt != _wholeAt);
    assertEq(_queuedQueue, 1);
    assertEq(_wholeQueue, 0);
    assertFalse(_queuedBatched);
    assertTrue(_wholeBatched);
    assertTrue(hub.staged(hub.runKey(1, 0, 0, _queuedAt, 1, false)));
    assertTrue(hub.staged(hub.runKey(1, 0, 0, _wholeAt, 0, true)));

    // A run extended from a recorded one.
    _one[0] = Entry({ kind: 0, first: "", second: "" });
    (bytes32 _twice, uint256 _twiceQueue, ) =
      hub.stage(1, 0, 0, _queuedAt, 1, false, _one);
    assertEq(_twiceQueue, 2);
    assertTrue(hub.staged(hub.runKey(1, 0, 0, _twice, 2, false)));

    // The words of a list of one and of two differ by more than their count.
    bytes32[] memory _a = new bytes32[](1);
    bytes32[] memory _b = new bytes32[](2);
    _a[0] = bytes32(uint256(7));
    _b[0] = bytes32(uint256(7));
    assertTrue(hub.list(_a) != hub.list(_b));
  }

  /// The zero hashes of an outbox, `z_0` to `z_32`.
  function zeros () private pure returns (bytes32[33] memory _z) {
    for (uint256 k = 0; k < 32; ++k) {
      _z[k + 1] = Codec.hash(_z[k], _z[k]);
    }
  }

  /**
    The root of an outbox holding `_leaves` from index 0, and the path of leaf
    `_at`, built here apart from the prover's tree.
  */
  function outbox (
    bytes32[] memory _leaves,
    uint256 _at
  ) private pure returns (bytes32 _root, bytes32[32] memory _path) {
    bytes32[33] memory _z = zeros();
    bytes32[] memory _level = _leaves;
    for (uint256 k = 0; k < 32; ++k) {
      _path[k] = (_at ^ 1) < _level.length ? _level[_at ^ 1] : _z[k];
      bytes32[] memory _up = new bytes32[]((_level.length + 1) / 2);
      for (uint256 i = 0; i < _up.length; ++i) {
        bytes32 _right = 2 * i + 1 < _level.length ? _level[2 * i + 1] : _z[k];
        _up[i] = Codec.hash(_level[2 * i], _right);
      }
      _level = _up;
      _at >>= 1;
    }
    _root = _level.length == 0 ? _z[32] : _level[0];
  }

  /// Machine `_k` as the session's last settlement leaves it, opened.
  function opened (uint256 _k) private view returns (Envelope memory) {
    return Envelope({
      app: vm.parseJsonBytes32Array(session, ".final_apps")[_k],
      inbox: vm.parseJsonBytes32Array(session, ".final_inboxes")[_k],
      held: uint256(vm.parseJsonBytes32Array(session, ".final_held")[_k]),
      outbox: vm.parseJsonBytes32Array(session, ".final_outboxes")[_k],
      exits: vm.parseJsonUintArray(session, ".final_exits")[_k],
      escrow: vm.parseJsonBytes32Array(session, ".final_escrows")[_k],
      posted: vm.parseJsonBytes32Array(session, ".final_posted")[_k]
    });
  }

  /**
    Value in and out, end to end: ether posted through the vaults, the runs
    settled under proven roots, each machine's configuration pinned, and every
    exit paid out of its vault by a path built here. Brainfuck pays back the
    ether sent with its message, machine 1 pays Alice's withdrawal, and the
    shielded machine pays Carol's payout; each vault then holds exactly what
    its machine says it holds.
  */
  function test_exits_are_paid_from_settled_roots () public {
    post();
    land("first");
    land("second");
    land("third");
    land("fourth");
    bytes32[] memory _finals =
      vm.parseJsonBytes32Array(session, ".final_configurations");
    uint256[] memory _machines = vm.parseJsonUintArray(session, ".exit_machine");
    bytes32[] memory _tos = vm.parseJsonBytes32Array(session, ".exit_to");
    bytes32[] memory _values = vm.parseJsonBytes32Array(session, ".exit_value");
    for (uint256 k = 0; k < 5; ++k) {
      Envelope memory _e = opened(k);
      assertEq(configuration(k), _finals[k], "settled where the session ends");
      assertEq(vaults[k].configuration(_e), _finals[k], "the envelope opens it");
      assertEq(hub.pin(k), _finals[k]);

      // The machine's exits, in order: the outbox built here is the guest's.
      bytes32[] memory _leaves = new bytes32[](_e.exits);
      uint256 _n;
      for (uint256 i = 0; i < _machines.length; ++i) {
        if (_machines[i] == k) {
          _leaves[_n++] = vaults[k].exit(_tos[i], uint256(_values[i]));
        }
      }
      assertEq(_n, _e.exits, "every exit the machine owes is listed");
      (bytes32 _root, ) = outbox(_leaves, 0);
      assertEq(_root, _e.outbox);

      _n = 0;
      for (uint256 i = 0; i < _machines.length; ++i) {
        if (_machines[i] != k) {
          continue;
        }
        (, bytes32[32] memory _path) = outbox(_leaves, _n);
        address _to = address(uint160(uint256(_tos[i])));
        uint256 _before = _to.balance;
        vaults[k].withdraw(_e, _n, _tos[i], uint256(_values[i]), _path, address(0));
        assertEq(_to.balance, _before + uint256(_values[i]), "the exit is paid");
        vm.expectRevert(Paid.selector);
        vaults[k].withdraw(_e, _n, _tos[i], uint256(_values[i]), _path, address(0));
        ++_n;
      }
      // Every message posted was consumed: what the vault holds is the purse.
      assertEq(address(vaults[k]).balance, _e.held, "the vault holds the purse");
    }
  }

  /**
    A fact about a machine, read on L1. The session proved, in zero knowledge,
    that machine 1 as the second root leaves it holds Alice's change of 70, and
    stated it in a root of its own (`holding`). Once the configuration is pinned
    the fact held there, for good; it holds of the machine's current
    configuration only until the fourth root spends the coin. Of a machine of
    another kind, or one never pinned there, it says nothing; of a machine of
    the right kind made from a forged genesis it reads as true, which is why a
    reader names the machine it trusts.
  */
  function test_a_fact_about_a_machine () public {
    post();
    land("first");
    land("second");
    bytes32 _configuration =
      vm.parseJsonBytes32(session, ".holding_configuration");
    bytes32 _statement = vm.parseJsonBytes32(session, ".holding_statement");
    bytes32 _program = vm.parseJsonBytes32(session, ".holding_program");
    assertEq(configuration(1), _configuration, "machine 1 stands where it was read");
    assertEq(
      MachineFact.fact(_configuration, _statement),
      vm.parseJsonBytes32(session, ".holding_fact")
    );
    (bytes32 _coins, , , , ) = hub.machines(1);

    // The root states the fact alone, and the hub keeps it as a set of one.
    Root memory _r = root("holding");
    string memory _land = vm.readFile(string.concat(DIR, "holding.land.json"));
    bytes32[] memory _programs =
      vm.parseJsonBytes32Array(_land, ".fact_programs");
    bytes32[] memory _facts = vm.parseJsonBytes32Array(_land, ".facts");
    assertEq(_facts.length, 1);
    assertEq(_programs[0], _program);
    Fact[] memory _stated = new Fact[](1);
    _stated[0] = Fact({ program: _programs[0], fact: _facts[0] });
    bytes32 _link = verify(_r);
    hub.settleTree(
      _r.steps, _stated, vm.parseJsonBytes(_land, ".shape"), _r.claim, _link, new Route[](0), new bytes32[][](0)
    );
    bytes32[] memory _words = new bytes32[](1);
    _words[0] = hub.factWord(_program, _facts[0]);
    bytes32 _set = hub.factRoot(_words);
    bytes32[] memory _path = new bytes32[](0);

    // Until it is pinned, the configuration is the machine's only now.
    assertFalse(MachineFact.heldAt(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
    assertTrue(MachineFact.holdsNow(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
    hub.pin(1);
    assertTrue(MachineFact.heldAt(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
    // Another statement, another kind, another machine of the kind: nothing.
    assertFalse(MachineFact.heldAt(
      hub, 1, _coins, _program, _configuration, bytes32(uint256(1)), _set, 0,
      _path
    ));
    (bytes32 _brainfuck, , , , ) = hub.machines(0);
    assertFalse(MachineFact.heldAt(
      hub, 1, _brainfuck, _program, _configuration, _statement, _set, 0, _path
    ));
    assertFalse(MachineFact.heldAt(
      hub, 3, _coins, _program, _configuration, _statement, _set, 0, _path
    ));

    // The fourth spends the coin: the fact held, and no longer holds.
    land("third");
    stage("fourth");
    Root memory _fourth = root("fourth");
    settle(_fourth.steps, _fourth.claim, verify(_fourth));
    assertTrue(configuration(1) != _configuration);
    assertTrue(MachineFact.heldAt(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
    assertFalse(MachineFact.holdsNow(
      hub, 1, _coins, _program, _configuration, _statement, _set, 0, _path
    ));

    // A coins machine whose creator wrote the coin into its genesis: the fact
    // reads true of it. Only the reader's own choice of machine refuses it.
    uint256 _forged = hub.create(_coins, _configuration, "forged", bytes32(0));
    hub.pin(_forged);
    assertTrue(MachineFact.heldAt(
      hub, _forged, _coins, _program, _configuration, _statement, _set, 0, _path
    ));
  }
}
